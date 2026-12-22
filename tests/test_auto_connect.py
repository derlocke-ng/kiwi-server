"""Auto-connect with two masters (backlog 196, 18 Dec 2026): kiwi-killswitch's network file version 2 from the profile, and the
machine agent's watch run for real against stand-ins: nmcli, kiwi-killswitch, ip, curl, the tunnels' byte counters, the clock.
With one master, or Auto-connect off, everything stays as it was."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace as NS

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import clientagent, machtable, ui  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

KEY = "a-client-key-of-the-test"
CA = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"
CONF_A = ("[Interface]\nPrivateKey = x\nAddress = 10.10.0.40/24\nDNS = 10.10.0.1\n[Peer]\nPublicKey = y\nPresharedKey = z\n"
          "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\nEndpoint = 203.0.113.10:51820\n")
CONF_B = CONF_A.replace("DNS = 10.10.0.1", "DNS = 10.11.0.2").replace("203.0.113.10", "192.168.2.70")
MANGO = {"name": "mango", "ip": "10.79.0.30", "macs": ["52:54:00:04:d7:23"]}
ACT = "/org/freedesktop/NetworkManager/ActiveConnection/"
# what origin/main wrote (machine agent 31) for this desktop with one master and with two: version 1, kept byte for byte
V1 = ('{"default": "full", "dns": ["10.10.0.1"], "domains": ["home"], "gateways": [{"ip": "10.79.0.30", "macs": '
      '["52:54:00:04:d7:23"], "name": "mango"}], "locked": false, "mesh": ["10.10.0.0/16"], "modes": ["full", "network", "off"], '
      '"network": "home", "version": 1, "vpn": "kiwi-home"}')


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
        return {}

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

    def test_one_master_keeps_version_1_byte_for_byte(self):
        body = clientagent.profile(network_folder(two=False), "desk", gateways=[MANGO])
        self.assertEqual(base64.b64decode(lines_of(body, "killswitch")[0]).decode(), V1)
        for key in ("killswitch2", "master", "gateway", "auto_connect"):
            self.assertEqual(lines_of(body, key), [], key)

    def test_two_masters_give_version_2_beside_version_1(self):
        body = clientagent.profile(network_folder(), "desk", gateways=[MANGO])
        self.assertEqual(base64.b64decode(lines_of(body, "killswitch")[0]).decode(), V1)       # (an older agent takes this one)
        v2 = json.loads(base64.b64decode(lines_of(body, "killswitch2")[0]))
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
        self.assertEqual(lines_of(body, "gateway"), ["10.79.0.30 52:54:00:04:d7:23 10.79.0.5:443 mango"])

    def test_the_file_keeps_to_kiwi_killswitchs_rules(self):
        """docs/network-masters.md there: no range, connection, name or domain twice; resolvers inside their master's
        ranges; a gateway's name once, at most 4 checks, literal address:port."""
        import ipaddress
        a = CONF_A.replace("0.0.0.0/0, ::/0", "10.10.0.0/16, 10.20.0.0/16")        # a linked network's range, named by both
        b = CONF_B.replace("0.0.0.0/0, ::/0", "10.11.0.0/16, 10.20.0.0/16").replace("DNS = 10.11.0.2", "DNS = 10.11.0.2, 9.9.9.9")
        gws = [MANGO, dict(MANGO, ip="10.79.0.31"), {"name": "medlar", "ip": "10.1.0.1", "macs": []}]
        v2 = clientagent.killswitch_masters("home", {"kind": "managed"}, [("crumble", "kiwi-home", a, "10.10.0.0/16"),
                                                                         ("crumble-b", "kiwi-home-b", b, "10.11.0.0/16")],
                                            gws, {"mango": ["10.79.0.5:443"] * 6})
        self.assertEqual([m["mesh"] for m in v2["masters"]], [["10.10.0.0/16", "10.20.0.0/16"], ["10.11.0.0/16"]])
        self.assertEqual(v2["masters"][1]["dns"], ["10.11.0.2"])                    # (one outside its ranges is left out)
        for m in v2["masters"]:
            self.assertTrue(all(any(ipaddress.ip_address(r) in ipaddress.ip_network(n) for n in m["mesh"]) for r in m["dns"]))
        self.assertEqual([g["name"] for g in v2["gateways"]], ["mango", "mango (10.79.0.31)"])    # no MAC: not trusted
        self.assertEqual(len(v2["gateways"][0]["check"]), 4)
        self.assertNotIn("check", v2["gateways"][1])
        self.assertEqual((v2["modes"], v2["default"], v2["locked"]), (["full"], "full", True))     # a managed desktop's
        self.assertIsNone(clientagent.killswitch_masters("home", {}, [("crumble", "kiwi-home", a, "10.10.0.0/16")], [], {}))

    def test_a_gateway_elsewhere_has_no_check(self):
        """Only where the control node stands on the gateway's LAN, at its site: a LAN with the same numbers at another
        site is not this one."""
        f = network_folder()
        self.assertEqual(clientagent.gateway_checks(f, [MANGO, {"name": "quince", "ip": "192.168.5.1", "macs": ["x"]}]),
                         {"mango": ["10.79.0.5:443"]})
        f.hosts["mango"].cfg["network"]["site"] = "office"
        self.assertEqual(clientagent.gateway_checks(f, [MANGO]), {})
        f.hosts["damson"].cfg["network"] = {"dhcp": True}                        # no static address: nothing to ask there
        self.assertEqual(clientagent.gateway_checks(f, [MANGO]), {})

    def test_auto_connect_off_keeps_what_it_had(self):
        body = clientagent.profile(network_folder(clients={"desk": {"auto_connect": False}}), "desk", gateways=[MANGO])
        self.assertEqual(lines_of(body, "auto_connect"), ["off"])
        self.assertEqual(base64.b64decode(lines_of(body, "killswitch")[0]).decode(), V1)
        for key in ("killswitch2", "master", "gateway"):
            self.assertEqual(lines_of(body, key), [], key)
        self.assertTrue(clientagent.auto_connect({}))
        self.assertFalse(clientagent.auto_connect({"auto_connect": False}))

    def test_what_its_report_says(self):
        got = clientagent.parse("exit_gateway lime or papaya\nauto_connect off\nexit_gateway bad\"name\n")
        self.assertEqual((got["exit_gateway"], got["auto_connect"]), ("lime or papaya", "off"))
        masters = [{"name": "crumble", "mesh": "10.10.0.0/16", "dns": "10.10.0.1"}, {"name": "crumble-b", "mesh": "10.11.0.0/16", "dns": "10.11.0.2"}]
        self.assertEqual(machtable.desk_exit({"exit_gateway": "mango"}, masters), "mango")
        self.assertEqual(machtable.desk_exit({"exit_via": "10.11.0.2"}, masters), "crumble-b")

    def test_the_watch_is_installed_with_the_agent_and_removed_with_it(self):
        s = clientagent.install_script(Fleet(tempfile.mkdtemp(), {"desk": {}}), "desk", "https://control.home", CA)
        self.assertIn("kiwi_unit kiwi-client-watch.service <<'KIWI_EOF'\n[Unit]", s)
        self.assertIn("ExecStart=/usr/local/sbin/kiwi-client-agent watch\nExecStopPost=/usr/local/sbin/kiwi-client-agent forget\n", s)
        self.assertNotIn("kiwi_enable kiwi-client-watch", s)                      # (its profile enables it, with two masters)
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

    def test_the_form_shows_it_with_two_masters_or_while_it_is_off(self):
        v = {"name": "desk", "block": {}, "install": {}, "masters": 2}

        def fields(view):
            this = next(g for g in ui.desktop_settings(view)[-1]["parts"] if g["title"] == "This desktop")
            return {r["field"]["name"]: r["field"] for r in this["rows"] if r.get("field")}
        got = fields(v)
        self.assertEqual((got["auto_connect"]["kind"], got["auto_connect"]["value"]), ("switch", True))
        self.assertNotIn("auto_connect", fields(dict(v, masters=0)))                     # one master: nothing it would change
        self.assertIs(fields(dict(v, masters=0, block={"auto_connect": False}))["auto_connect"]["value"], False)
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


NM_RUN = "8affdee65dfa4e808e67b2093b99aab6"
STUBS = {
    # the masters' VPN addresses that answer a ping (one per line in `pings`): one that is about to stop does not
    "ping": 'echo "${@: -1}" >> T/pinged; grep -qx "${@: -1}" T/pings 2>/dev/null',
    # the control node: the profile, signed, or the answer to a report; and the control page on the LAN (--interface)
    "curl": r'''o=; h=; u=; check=; all="$*"
while [ $# -gt 0 ]; do case $1 in -o) o=$2; shift ;; -D) h=$2; shift ;; --interface) check=1 ;; https://*) u=$1 ;; esac; shift; done
if [ -n "$check" ]; then echo "$all" >> T/curl-check; [ -e T/home-answers ]; exit; fi
case $u in */api/client/profile) cp T/profile "$o"; printf "HTTP/2 200\r\nX-Kiwi-Sign: %s\r\n" "$(cat T/profile.sign)" > "$h"; printf 200 ;;
  *) cp T/answer "$o" 2>/dev/null || : > "$o"; printf 200 ;; esac
''',
    # NetworkManager: its connections, which are up, and what each one's never-default and autoconnect are (T/nd.NAME, T/ac.NAME)
    "nmcli": r'''echo "nmcli $*" >> T/nm
[ "$1" = -w ] && shift 2
case "$*" in
  "connection modify "*) c=$3; shift 3
      while [ $# -gt 1 ]; do
        case $1 in ipv4.never-default) echo "$2" > "T/nd.$c" ;; connection.autoconnect) echo "$2" > "T/ac.$c" ;; esac; shift 2
      done ;;
  "-g ipv4.never-default connection show "*) cat "T/nd.${*: -1}" 2>/dev/null || echo no ;;
  "-t -f NAME connection show") cat T/conns 2>/dev/null ;;
  "-t -f NAME connection show --active") cat T/active 2>/dev/null ;;
  "connection import type wireguard file "*) f=${*: -1}; b=$(basename "$f" .conf); cp "$f" "T/imported.$b"; echo "$b" >> T/conns
      rm -f "T/nd.$b" "T/ac.$b" ;;
  "-g GENERAL.CON-PATH device show "*) cat "T/act.${*: -1}" 2>/dev/null ;;
  "connection up "*) grep -qx "$3" T/active 2>/dev/null || echo "$3" >> T/active ;;
  "connection down "*) grep -vx "$3" T/active > T/active.new; mv T/active.new T/active ;;
esac
exit 0
''',
    # the kill switch's status: T/ks-status, or what T/ks-status.sh says (one that answers to the file it reads)
    "kiwi-killswitch": '[ -x T/ks-status.sh ] && exec T/ks-status.sh\ncat T/ks-status 2>/dev/null\n',
    "kiwi-killswitchd": 'exit 0\n',
    "ip": r'''case "$*" in
  "-4 route show default table main") cat T/route 2>/dev/null ;;
  "neigh show "*) cat T/neigh 2>/dev/null ;;
esac
exit 0
''',
    # the clock: T/now when the test sets it
    "date": '[ "$1" = +%s ] && [ -s T/now ] && exec cat T/now\nexec /usr/bin/env PATH=/usr/bin:/bin date "$@"\n',
    # time passes: whatever a master that answers sends comes in meanwhile
    "sleep": r'''for c in $(cat T/answering 2>/dev/null); do
  f=T/sys/net/$c/statistics/rx_bytes; [ -f "$f" ] && echo $(( $(cat "$f") + 100 )) > "$f"
done
[ -d T/says ] && cp -r T/says/. T/udp/          # (a question over UDP empties the file that stands for the DNS server)
exit 0
''',
    "systemctl": r'''echo "systemctl $*" >> T/systemctl
[ "$*" = "show -p InvocationID --value NetworkManager.service" ] && exec cat T/nm-run
for a; do case $a in *.service|*.timer) u=$a ;; esac; done
case "$*" in
  *is-enabled*|*is-active*) [ -e "T/enabled.$u" ] ;;
  "enable "*) : > "T/enabled.$u" ;;
  "disable "*) rm -f "T/enabled.$u" ;;
esac
''',
    "logger": 'shift 2; echo "$*" >> T/logged\n',
    "lsblk": 'exit 0\n',
    "update-ca-trust": 'exit 0\n',
}
FULL = "network = home\nnetwork_mode = full\nnetwork_version = 2\nnetwork_master_states = []\nnetwork_gateway = not checked\nvpn = \n"          # kiwi-killswitch 0.4 with a file version 2


class TestTheAgent(unittest.TestCase):
    """The machine agent with a profile of two masters, its watch's looks one by one. flock is the real one: the watch and the
    profile's apply take turns."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        for d in ("agent", "bin", "run", "state", "anchors", "sys/net", "udp"):
            os.makedirs(os.path.join(self.t, d))
        self.w("agent/conf", "URL=https://control.home\nNAME=desk\n")
        self.w("agent/key", KEY, 0o600)
        self.w("agent/salt", "s\n")
        self.w("agent/ca.pem", CA)
        self.w("agent/facts.sh", "echo os Test\n")
        self.w("boot_id", "boot-1\n")
        self.w("nm-run", NM_RUN + "\n")
        for name, body in STUBS.items():
            self.w("bin/" + name, "#!/bin/bash\n" + body.replace("T/", self.t + "/"), 0o755)
        self.w("ks-status", "network = home\nnetwork_mode = full\nnetwork_version = 1\nnetwork_master_states = []\nvpn = \n")     # 0.4.1 with a file version 1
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
                       .replace("/run/kiwi-client", self.t + "/run/kiwi-client")
                       .replace("/etc/NetworkManager", self.t + "/sys/NetworkManager")
                       .replace("/sys/class/net", self.t + "/sys/net")
                       .replace("/dev/udp/", self.t + "/udp/")
                       .replace("/proc/sys/kernel/random/boot_id", self.t + "/boot_id"))
        for path in ("/etc/", "/var/lib/", "/sys/class", "/dev/udp", "/proc/sys/kernel/random"):
            self.assertNotIn(path, self.script.replace(self.t, ""), "a system path left in the script under test")
        path = os.path.join(self.t, "bin", "kiwi-client-agent")
        with open(path, "w") as f:
            f.write(self.script)
        os.chmod(path, 0o755)
        self.give(clientagent.profile(network_folder(), "desk", gateways=[MANGO]))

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

    def give(self, body):
        self.body = body
        self.w("profile", body.decode())
        self.w("profile.sign", clientagent.profile_signature(KEY, "desk", body))

    def env(self):
        return dict(os.environ, PATH=self.t + "/bin:" + os.environ["PATH"])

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

    def counters(self, conn, rx, tx):
        self.w("sys/net/%s/statistics/rx_bytes" % conn, "%d\n" % rx)
        self.w("sys/net/%s/statistics/tx_bytes" % conn, "%d\n" % tx)

    def nd(self):
        """never-default of the two masters' connections, as NetworkManager has them."""
        return tuple((self.read("nd.%s" % c) or "no\n").strip() for c in ("kiwi-home", "kiwi-home-b"))

    def at_home(self):
        self.w("route", "default via 10.79.0.30 dev enp1s0 proto dhcp src 10.79.0.40 metric 100\n")
        self.w("neigh", "10.79.0.30 dev enp1s0 lladdr 52:54:00:04:D7:23 REACHABLE\n")
        self.w("act.enp1s0", ACT + "7\n")
        self.w("home-answers", "")

    def test_version_2_where_the_kill_switch_reads_it_and_its_masters_connections_are_the_agents(self):
        self.apply()
        v2 = json.loads(base64.b64decode(lines_of(self.body, "killswitch2")[0]))
        self.assertEqual(self.policy(), v2)
        self.assertEqual(oct(os.stat(os.path.join(self.t, "sys/kiwi-killswitch/network.json")).st_mode & 0o777), "0o644")
        for conn, mesh in (("kiwi-home", "10.10.0.0/16"), ("kiwi-home-b", "10.11.0.0/16")):
            conf = self.read("imported." + conn)
            self.assertRegex(conf, r"AllowedIPs = %s, 0\.0\.0\.0/0" % mesh)           # its range, and the Internet if it is the exit
            self.assertEqual(conf.count("PersistentKeepalive"), 1)
        nm = self.read("nm")
        self.assertIn("connection modify kiwi-home ipv4.never-default no ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertIn("connection modify kiwi-home-b ipv4.never-default yes ipv4.dns-search ~.,~home ipv4.dns-priority -50 "
                      "ipv6.method disabled wireguard.fwmark 51820 wireguard.listen-port 0 connection.autoconnect yes", nm)
        self.assertEqual(self.nd(), ("no", "yes"))
        # the file before the connections: their handshakes need the kill switch to know the masters
        self.assertLess(self.read("logged").index("the kill switch's network policy is in place"),
                        self.read("logged").index("its VPN connection kiwi-home is made"))
        self.assertIn("systemctl enable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertEqual(self.read("state/auto"), "on\n")

    def test_version_1_with_a_kill_switch_that_does_not_read_version_2(self):
        self.w("ks-status", "network = home\nnetwork_mode = full\nvpn = \n")         # kiwi-killswitch 0.3.6
        self.apply()
        self.assertEqual(self.read("sys/kiwi-killswitch/network.json"), V1 + "\n")
        self.assertIn("AllowedIPs = 0.0.0.0/0\n", self.read("imported.kiwi-home"))  # as before: it owns that connection
        self.assertNotIn("connection modify kiwi-home ipv4", self.read("nm"))
        self.assertFalse(self.there("state/ks.v2"))
        self.look(1000)                                                         # (and it stays so)
        self.assertTrue(self.there("state/profile.sum"))
        # it reads version 2 after an update: the watch's next look has the profile applied once more
        self.w("ks-status", "network = home\nnetwork_mode = full\nnetwork_version = 1\nvpn = \n")
        self.look(1001)
        self.assertFalse(self.there("state/profile.sum"))
        self.assertIn("systemctl start --no-block kiwi-client-agent.service", self.read("systemctl"))

    def test_the_internet_moves_to_the_master_that_answers_and_back(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.counters("kiwi-home", 1000, 1000)
        self.counters("kiwi-home-b", 1000, 1000)
        self.look(1000)
        self.look(1003, quick=True)                                             # nothing sent: nothing asked
        self.assertEqual((self.read("run/kiwi-client-watch/exit.quiet"), self.read("nm")), ("", ""))     # (nor NetworkManager)
        self.counters("kiwi-home", 1000, 4000)                                  # sent, and nothing came back
        self.look(1006, quick=True)
        self.assertEqual(self.read("run/kiwi-client-watch/exit.quiet"), "1006\n")
        self.w("answering", "kiwi-home-b\n")
        self.look(1012, quick=True)                                             # 6 s: not yet
        self.assertEqual(self.read("state/exit"), "")
        self.look(1021, quick=True)                                             # 15 s: crumble-b answers, it takes over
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
        self.look(1030)                                                         # crumble asked again only after 30 s
        self.assertEqual(self.read("state/exit"), "b\n")
        self.assertNotIn("connection modify", self.read("nm"))                  # (both as they should be: nothing anew)
        self.w("answering", "kiwi-home\nkiwi-home-b\n")
        self.look(1052, quick=True)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))
        self.assertIn("its master crumble answers again", self.read("logged"))
        self.assertEqual(self.policy()["prefer"], "crumble")

    QUESTION = b"\x4c\x69\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0d_kiwi-leaving\x04home\x00\x00\x01\x00\x01"

    def says(self, ip, answers):
        """The DNS server at `ip` answers whether its master stops in a moment: a file read where the question ended."""
        for d in ("udp", "says"):
            self.w("%s/%s/53" % (d, ip), "?" * len(self.QUESTION) + "Li\x01\x00\x00\x01\x00%s" % chr(answers) + "." * 20)

    def test_a_master_that_says_it_stops_is_left_before_it_does(self):
        """kiwi-stack's ks_leave (22 Dec 2026): 35 s before a master stops on purpose its DNS server answers _kiwi-leaving.home."""
        self.apply()
        self.assertIn("a crumble 10.10.0.1 home 10.10.0.1\n", self.read("state/masters"))
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.counters("kiwi-home", 1000, 1000)
        self.counters("kiwi-home-b", 1000, 1000)
        self.w("answering", "kiwi-home\nkiwi-home-b\n")
        self.says("10.10.0.1", 0), self.says("10.11.0.2", 0)
        self.look(1000)
        self.assertEqual(self.read("state/exit"), "")                           # neither stops: as it was
        self.assertIn("10.10.0.1\n", self.read("pinged"))
        with open(os.path.join(self.t, "udp/10.10.0.1/53"), "rb") as f:
            self.assertTrue(f.read().startswith(self.QUESTION))
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 1)
        self.look(1015)
        self.assertEqual(self.read("state/exit"), "")                           # both do: nowhere to go
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 0)
        self.look(1018, quick=True)
        self.assertEqual(self.read("state/exit"), "")                           # (a quick look asks nobody)
        self.look(1030)
        self.assertEqual((self.read("state/exit"), self.nd()), ("b\n", ("yes", "no")))
        self.assertIn("its master crumble stops in a moment: its Internet goes through crumble-b now", self.read("logged"))
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 0)
        self.look(1062)                                                         # crumble answers, and still says so
        self.assertEqual(self.read("state/exit"), "b\n")
        self.says("10.10.0.1", 0), self.says("10.11.0.2", 0)
        self.look(1095)
        self.assertEqual((self.read("state/exit"), self.nd()), ("", ("no", "yes")))

    def test_a_master_that_answers_a_ping_is_not_asked_whether_it_stops(self):
        """The question stays in its Pi-hole's log for 91 days: 32 MB for each desktop at one every 15 s (22 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.counters("kiwi-home", 1000, 1000)
        self.counters("kiwi-home-b", 1000, 1000)
        self.w("answering", "kiwi-home\nkiwi-home-b\n")
        self.says("10.10.0.1", 1), self.says("10.11.0.2", 0)
        self.w("pings", "10.10.0.1\n10.11.0.2\n")
        self.look(1000)
        with open(os.path.join(self.t, "udp/10.10.0.1/53"), "rb") as f:
            self.assertFalse(f.read().startswith(self.QUESTION))
        self.assertEqual(self.read("state/exit"), "")
        self.w("pings", "10.11.0.2\n")                                          # about to stop: no answer to a ping any more
        self.look(1015)
        self.assertEqual(self.read("state/exit"), "b\n")

    def test_neither_answers_it_stays(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.counters("kiwi-home", 1000, 1000)
        self.counters("kiwi-home-b", 1000, 1000)
        self.look(1000)
        self.counters("kiwi-home", 1000, 4000)
        self.look(1003)
        self.look(1020)
        self.assertEqual((self.read("state/exit"), self.read("run/kiwi-client-watch/exit.quiet")), ("", "1020\n"))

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

    def test_up_and_down_with_the_kill_switchs_mode_and_what_its_person_does_then(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", "network = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = my-vpn\n")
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
        self.w("ks-status", "network = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = kiwi-home\n")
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
        self.counters("kiwi-home", 1000, 1000)
        self.counters("kiwi-home-b", 1000, 1000)
        self.look(1000)
        self.assertEqual((self.read("state/exit"), self.nd(), self.policy()["prefer"]), ("none\n", ("yes", "yes"), "crumble"))
        self.counters("kiwi-home", 1000, 3000)                                  # its questions out, nothing back
        self.look(1003, quick=True)
        self.w("answering", "kiwi-home-b\n")
        self.look(1019, quick=True)
        self.assertEqual(self.policy()["prefer"], "crumble-b")
        self.assertIn("its names are asked at crumble-b now", self.read("logged"))
        self.assertEqual((self.read("state/exit"), self.nd()), ("none\n", ("yes", "yes")))   # (no default route for either)
        self.assertIn("prefer crumble-b\n", self.read("run/kiwi-client/connect"))

    def test_home_only_after_its_own_check_and_never_on_a_new_activation(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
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
        # all four, with NetworkManager's run (kiwi-killswitch 0.4.1 refuses a record without it; 0.4.0 passes it over)
        self.assertEqual(self.policy()["verified"], {"gateway": "mango", "device": "enp1s0", "activation": ACT + "7",
                                                     "nm_invocation": NM_RUN})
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

    def test_a_kill_switch_that_does_not_bind_the_check_to_networkmanagers_run_trusts_no_gateway(self):
        """kiwi-killswitch 0.4.0 takes a `verified` without NetworkManager's run, so one would outlive a restart of
        NetworkManager: it gets none, the agent does not even check, and the masters keep the Internet (18 Dec 2026)."""
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", "network = home\nnetwork_mode = full\nnetwork_version = 2\nvpn = \n")      # 0.4.0
        self.at_home()
        self.w("curl-check", "")
        self.look(1000)
        self.assertNotIn("verified", self.policy())
        self.assertEqual(self.read("curl-check"), "")
        self.assertNotEqual(self.read("state/exit"), "gw\n")
        self.assertIn("no", self.nd())                                          # a master keeps the default route
        self.w("ks-status", FULL)                                               # 0.4.1: checked and trusted
        self.look(1070)
        self.assertEqual(self.policy()["verified"]["gateway"], "mango")
        self.w("ks-status", "network = home\nnetwork_mode = full\nnetwork_version = 2\nvpn = \n")      # back to 0.4.0
        self.look(1140)
        self.assertNotIn("verified", self.policy())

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
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s\n" % (ACT, NM_RUN))
        self.apply()
        self.assertEqual(self.policy()["verified"]["gateway"], "mango")
        self.w("state/gateways", "10.79.0.31 52:54:00:04:d7:23 - quince\n")      # a new profile: mango is gone
        self.apply()
        self.assertNotIn("verified", self.policy())

    def test_an_older_kill_switch_or_none_brings_version_1_back(self):
        """kiwi-killswitch 0.3.x refuses a file version 2 ("missing vpn, dns, mesh, domains") and then has no policy at all;
        one that is gone says nothing. Version 1 at once, the connections as before, the profile again (review of 18 Dec 2026)."""
        self.apply()
        self.w("ks-status", "network = home\nnetwork_mode = own\nnetwork_version = 2\nvpn = \n")
        self.look(1000)                                                         # (own: its masters down)
        self.w("ks-status", "running = yes\nnetwork_error = missing vpn, dns, mesh, domains\nvpn = \n")
        self.look(1001)
        self.assertEqual(self.policy(), json.loads(V1))
        self.assertFalse(self.there("state/ks.v2"))
        self.assertTrue(self.there("state/ks2.refused"))
        nm = self.read("nm")
        for c in ("kiwi-home", "kiwi-home-b"):
            self.assertIn("connection modify %s connection.autoconnect yes" % c, nm)
        self.assertIn("-w 15 connection up kiwi-home-b", nm)
        self.assertNotIn("connection up kiwi-home\n", nm)                       # (the kill switch's, under version 1)
        self.assertFalse(self.there("state/profile.sum"))
        self.assertIn("version 1 again", self.read("logged"))
        self.w("ks-status", "network = home\nnetwork_mode = full\nvpn = \n")     # it takes version 1: that stays
        self.w("state/profile.sum", "x\n")
        self.look(1002)
        self.assertEqual((self.read("state/profile.sum"), self.policy()), ("x\n", json.loads(V1)))
        # gone altogether
        self.apply(fresh=True)
        self.w("ks-status", FULL)
        os.remove(os.path.join(self.t, "state", "ks2.refused"))
        self.apply(fresh=True)
        self.assertTrue(self.there("state/ks.v2"))
        os.remove(os.path.join(self.t, "bin", "kiwi-killswitchd"))
        self.w("active", "")
        self.look(1700)
        self.assertEqual(self.policy(), json.loads(V1))
        self.assertIn("-w 15 connection up kiwi-home\n", self.read("nm"))
        self.assertIn("-w 15 connection up kiwi-home-b", self.read("nm"))

    def test_a_refused_file_version_2_is_not_tried_again(self):
        """kiwi-killswitch 0.4 refusing the file version 2 keeps its last good one and says why: version 1, and this file
        version 2 not again until the network's changes (review of 18 Dec 2026)."""
        self.w("ks-status.sh", "#!/bin/bash\necho 'network = home'; echo 'network_mode = full'; echo 'network_version = 1'; echo 'vpn = '\n"
               "grep -q '\"version\": 2' %s/sys/kiwi-killswitch/network.json 2>/dev/null && echo 'network_error = prefer: no'\n" % self.t, 0o755)
        self.apply()
        self.assertEqual(self.policy(), json.loads(V1))
        self.assertFalse(self.there("state/ks.v2"))
        self.assertIn("does not take the network's file version 2 (prefer: no): version 1 instead", self.read("logged"))
        self.look(1000)
        self.assertTrue(self.there("state/profile.sum"))                       # (not again: it refused this very file)
        self.assertEqual(self.policy(), json.loads(V1))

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
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s\n" % (ACT, NM_RUN))
        self.w("state/vpn-b.sum", "x\n")
        r = subprocess.run(["bash", "-c", facts], env=dict(self.env(), d=self.t + "/agent"), capture_output=True, text=True, timeout=30)
        got = clientagent.parse(r.stdout)
        self.assertEqual((got.get("exit_gateway"), got.get("auto_connect"), got.get("exit")), ("mango", "on", None))

    def test_the_watch_looks_when_networkmanager_says_something_changed(self):
        self.apply()
        self.w("active", "kiwi-home\nkiwi-home-b\n")
        self.w("ks-status", FULL)
        self.w("run/kiwi-client-watch/verified", "mango|enp1s0|%s7|boot-1|%s\n" % (ACT, NM_RUN))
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

    def test_auto_connect_off_stops_the_watch(self):
        self.apply()
        self.give(clientagent.profile(network_folder(clients={"desk": {"auto_connect": False}}), "desk", gateways=[MANGO]))
        self.apply()
        self.assertIn("systemctl disable -q --now kiwi-client-watch.service", self.read("systemctl"))
        self.assertEqual(self.policy(), json.loads(V1))                         # version 1 again, as before
        self.assertEqual(self.read("state/auto"), "off\n")
        self.assertFalse(self.there("state/masters"))
        self.w("nm", "")
        self.run_agent("look")                                                   # its watch has nothing to do
        self.assertEqual(self.read("nm"), "")


if __name__ == "__main__":
    unittest.main()
