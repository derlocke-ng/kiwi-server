"""SSH logins by person (backlog 184, step 3): what a machine's agent tells of its journal, who the control node says it
was, and what it leaves out."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have  # noqa: E402
from kiwiserver import cli, controlsync, machineagent, remote, sshca, sshlogins, store as storemod, timeline  # noqa: E402

FP, OWN, ANNAS = "SHA256:" + "a" * 43, "SHA256:" + "n" * 43, "SHA256:" + "b" * 43
KEYS = {OWN: "", ANNAS: "anna@laptop"}


def login(address="10.8.0.5", method="publickey", key=FP, ident="", user="core", kind="in", program="", at=0):
    return {"kind": kind, "at": at or int(time.time()), "program": program, "user": user, "address": address, "method": method,
            "key": key, "id": ident}


def line(x):
    return " ".join(["kiwi-login", x["kind"], str(x["at"])] + ([x["program"]] if x["kind"] == "sudo" else [])
                    + [x["user"], x["address"], x["method"], x["key"] or "-"] + ([x["id"]] if x["id"] else []))


class WordsTest(unittest.TestCase):
    def test_a_reports_lines(self):
        body = "\n".join(["kiwi-engine agent 6",
                          "kiwi-login in 1797950000 core 10.8.0.5 publickey %s kiwi:carlas-pc/carla" % FP,
                          "kiwi-login sudo 1797950060 systemctl core 10.8.0.5 publickey %s kiwi:carlas-pc/carla" % FP,
                          "kiwi-login in 1797950100 core 192.168.2.9 password -",
                          "kiwi-login in soon core 10.8.0.5 publickey -",                    # no time
                          "kiwi-login in 1797950000 core;rm 10.8.0.5 publickey -",           # no user's name
                          "kiwi-login out 1797950000 core 10.8.0.5 publickey -",
                          # a key signed for somebody (sshca sign): its identity has spaces, and it is a login like any
                          "kiwi-login in 1797950200 core 10.8.0.5 publickey %s core (id_ed25519.pub)" % FP]).encode()
        got = sshlogins.parse(body)
        self.assertEqual([(x["kind"], x["at"], x["program"], x["user"], x["address"], x["method"], x["key"], x["id"]) for x in got],
                         [("in", 1797950000, "", "core", "10.8.0.5", "publickey", FP, "kiwi:carlas-pc/carla"),
                          ("sudo", 1797950060, "systemctl", "core", "10.8.0.5", "publickey", FP, "kiwi:carlas-pc/carla"),
                          ("in", 1797950100, "", "core", "192.168.2.9", "password", "", ""),
                          ("in", 1797950200, "", "core", "10.8.0.5", "publickey", FP, "core (id_ed25519.pub)")])
        self.assertEqual(sshlogins.parse(b"kiwi-engine agent 6\n"), [])
        # no line is dropped for what its method or its program is called (the review, 4b)
        got = sshlogins.parse("kiwi-login in 1 core 10.8.0.5 keyboard-interactive/pam -\nkiwi-login sudo 2 bash~ core 10.8.0.5 publickey -\n"
                              "kiwi-login sudo 3 $(id) core 10.8.0.5 publickey -")
        self.assertEqual([(x["method"], x["program"]) for x in got],
                         [("keyboard-interactive/pam", ""), ("publickey", "bash?"), ("publickey", "??id?")])

    def test_who_it_was(self):
        who = lambda x: sshlogins.who(x, {"carlas-pc", "office-pc", "annas-pixel", "admin"},     # noqa: E731
                                      {"carlas-pc": "carla", "office-pc": "*", "annas-pixel": "anna", "thinkpad": "-"},
                                      {"10.8.0.7": "annas-pixel", "10.8.0.9": "kiosk"}, KEYS, reserved=("admin", "scim"))
        # the certificate names the controller; its person is the control node's word, not the certificate's
        self.assertEqual(who(login(ident="kiwi:carlas-pc")), ("carlas-pc", "carla", "certificate"))
        self.assertEqual(who(login(ident="kiwi:carlas-pc/mallory")), ("carlas-pc", "carla", "certificate"))
        # a shared computer: whoever is logged in there, as its certificate says
        self.assertEqual(who(login(ident="kiwi:office-pc/bert")), ("office-pc", "bert", "certificate"))
        self.assertEqual(who(login(ident="kiwi:office-pc")), ("office-pc", "", "certificate"))
        # a controller that is none (any more): named as it says, and nobody's
        self.assertEqual(who(login(ident="kiwi:gone-pc/carla")), ("gone-pc", "", "certificate"))
        # the page's own names are no controller's (the review, 3): written as what the login else says
        self.assertEqual(who(login(ident="kiwi:admin", key=OWN))[0], "network SSH key")
        self.assertEqual(who(login(ident="kiwi:scim", key=FP))[0], "SSH key")
        # no certificate: a key somebody put into the settings, by its name, wherever it comes from (the address is the
        # VPN client container's for everybody on a machine that has one: the review, 5)
        self.assertEqual(who(login(address="10.8.0.7", key=ANNAS)), ("anna@laptop", "", "SSH key"))
        self.assertEqual(who(login(key=ANNAS)), ("anna@laptop", "", "SSH key"))
        # the network's own key says nobody: the device at that address on the VPN, and its person when it is a controller
        self.assertEqual(who(login(address="10.8.0.7", key=OWN)), ("annas-pixel", "anna", "SSH key"))
        self.assertEqual(who(login(address="10.8.0.9", key=OWN)), ("kiosk", "", "SSH key"))
        # else the network's own key, any other key, a password
        self.assertEqual(who(login(key=OWN)), ("network SSH key", "", "SSH key"))
        self.assertEqual(who(login(key=FP)), ("SSH key", "", "SSH key"))
        self.assertEqual(who(login(method="password", key="")), ("password", "", "password"))
        # another one's certificate (sshca sign, for a person's own key) is no controller's name
        self.assertEqual(who(login(ident="core (id_ed25519.pub)", key=ANNAS)), ("anna@laptop", "", "certificate"))
        self.assertEqual(who(login(ident="core (id_ed25519.pub)")), ("SSH key", "", "certificate"))

    def test_the_control_nodes_own(self):
        mine = {"10.8.0.2", "10.89.0.4"}
        self.assertTrue(sshlogins.own(login(ident="kiwi:control"), mine, KEYS))
        self.assertTrue(sshlogins.own(login(address="10.8.0.2", key=OWN), mine, KEYS))     # (a machine that does not trust the CA yet)
        self.assertFalse(sshlogins.own(login(address="10.8.0.5", key=OWN), mine, KEYS))    # the same key from elsewhere
        self.assertFalse(sshlogins.own(login(address="10.8.0.2", key=ANNAS), mine, KEYS))  # somebody's key at its machine
        self.assertFalse(sshlogins.own(login(address="10.8.0.2", method="password", key=""), mine, KEYS))
        self.assertFalse(sshlogins.own(login(address="10.8.0.2", ident="kiwi:carlas-pc", key=OWN), mine, KEYS))

    @unittest.skipUnless(have("ssh-keygen"), "ssh-keygen not installed")
    def test_a_keys_fingerprint_is_the_one_sshd_logs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "anna@laptop", "-f", d + "/k"], check=True)
        with open(d + "/k.pub") as fh:
            pub = fh.read()
        said = subprocess.run(["ssh-keygen", "-lf", d + "/k.pub"], capture_output=True, text=True, check=True).stdout.split()[1]
        self.assertEqual(sshlogins.fingerprint(pub), said)
        self.assertEqual(sshlogins.fingerprint('command="x" ' + pub), said)     # (with options before it)
        self.assertEqual((sshlogins.fingerprint("secrets/admin.pub"), sshlogins.fingerprint("ssh-ed25519 !!!")), ("", ""))

    def test_the_audit_log_says_it(self):
        e = {"time": "2026-12-22T10:00:05+0100", "when": "2026-12-22T10:00:00+0100", "user": "carlas-pc", "person": "carla",
             "what": "ssh sudo", "hosts": ["fig"], "address": "10.8.0.5", "part": "systemctl", "how": "certificate"}
        got = timeline._logged(e)
        self.assertEqual((got["what"], got["who"], got["hosts"], got["device"], got["kind"]),
                         ("Ran with sudo · systemctl", "carla (10.8.0.5)", ["fig"], "carlas-pc", "task"))
        got = timeline._logged(dict(e, what="ssh login", part="", person="", user="network SSH key"))
        self.assertEqual((got["what"], got["who"], got["time"]), ("Logged in by SSH", "network SSH key (10.8.0.5)", "2026-12-22T10:00:00+0100"))


def entry(n, comm, message, at=1797950000, **more):
    """One line of `journalctl -o json`."""
    return json.dumps(dict({"__CURSOR": "s=1;i=%d" % n, "__REALTIME_TIMESTAMP": "%d123456" % at, "MESSAGE": message,
                            "_PID": str(more.pop("pid", 100 + n)), "_COMM": comm, "_UID": "0"}, **more),
                      separators=(",", ":") if n % 2 else (", ", " : "))      # (as journalctl writes it, now and before)


def accepted(user="core", address="10.8.0.5", ident="kiwi:carlas-pc/carla"):
    return "Accepted publickey for %s from %s port 51234 ssh2: ED25519-CERT SHA256:%s ID %s (serial 0) CA ED25519 SHA256:%s" % (
        user, address, "a" * 43, ident, "c" * 43)


JOURNAL = [
    entry(1, "sshd-session", accepted(), pid=100),
    entry(2, "systemd-logind", "New session 7 of user core.", at=1797950001, SESSION_ID="7", LEADER="100"),
    entry(3, "sudo", "    core : TTY=pts/0 ; PWD=/var/home/core ; USER=root ; COMMAND=/usr/bin/systemctl restart sshd", at=1797950060,
          _SYSTEMD_SESSION="7"),
    entry(4, "sudo", "    core : TTY=pts/0 ; PWD=/var/home/core ; USER=root ; COMMAND=/usr/bin/systemctl status sshd", at=1797950061,
          _SYSTEMD_SESSION="7"),
    entry(5, "sudo", "    core : PWD=/var/home/core ; USER=root ; COMMAND=/bin/sh -c true", at=1797950062, _SYSTEMD_SESSION="7"),
    entry(6, "sshd-session", "Root login accepted for forced command.", at=1797950100, pid=200),
    entry(7, "sshd-session", "Accepted publickey for root from 10.8.0.3 port 40000 ssh2: ED25519 SHA256:%s" % ("c" * 43), at=1797950100, pid=200),
    entry(8, "sshd-session", "Accepted keyboard-interactive/pam for core from 192.168.2.9 port 2222 ssh2", at=1797950200, pid=300),
    entry(9, "systemd-logind", "New session 8 of user core.", at=1797950201, SESSION_ID="8", LEADER="300"),
    entry(10, "sudo", "    core : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=./sh,x", at=1797950202, _SYSTEMD_SESSION="8"),
]


@unittest.skipUnless(have("bash") and have("awk"), "bash or awk not installed")
class AgentTest(unittest.TestCase):
    """The machine's side (machineagent.SCRIPT, logins): its journal's lines as the report's."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fn = re.search(r"^logins\(\) \{.*?^\}$", machineagent.SCRIPT, re.S | re.M).group(0)
        os.makedirs(self.t + "/bin")
        self.journal(JOURNAL)
        with open(self.t + "/bin/journalctl", "w") as fh:
            fh.write('#!/bin/sh\necho "$@" >> "%s/asked"\ncat "%s/journal"\n' % (self.t, self.t))
        os.chmod(self.t + "/bin/journalctl", 0o755)

    def journal(self, lines):
        with open(self.t + "/journal", "w") as fh:
            fh.write("\n".join(lines) + "\n")

    def run_(self, admin="core"):
        r = subprocess.run(["bash", "-c", 'st="%s"; ADMIN="%s"; %s\nlogins' % (self.t, admin, self.fn)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=self.t + "/bin" + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def cursor(self):
        with open(self.t + "/logins.cursor.next") as fh:
            return fh.read().strip()

    def test_the_agent_script_still_parses(self):
        path = self.t + "/agent.sh"
        with open(path, "w") as fh:
            fh.write(machineagent.SCRIPT)
        self.assertEqual(subprocess.run(["bash", "-n", path], capture_output=True, text=True).stderr, "")
        if have("shellcheck"):
            with open(self.t + "/logins.sh", "w") as fh:
                fh.write("#!/bin/bash\nst=/x\nADMIN=core\n" + self.fn + "\nlogins\n")
            r = subprocess.run(["shellcheck", "-S", "warning", "-s", "bash", self.t + "/logins.sh"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_logins_and_sudo_at_a_terminal(self):
        who = "core 10.8.0.5 publickey SHA256:%s kiwi:carlas-pc/carla" % ("a" * 43)
        got = self.run_()
        self.assertEqual(got, ["kiwi-login in 1797950000 " + who,
                               "kiwi-login sudo 1797950060 systemctl " + who,      # a program once, not what a tool runs
                               "kiwi-login in 1797950200 core 192.168.2.9 keyboard-interactive/pam -",
                               "kiwi-login sudo 1797950202 sh,x core 192.168.2.9 keyboard-interactive/pam -"])
        # and the control node takes every one of them: no method and no program's name drops a line (the review, 4b)
        self.assertEqual([(x["kind"], x["method"], x["program"]) for x in sshlogins.parse("\n".join(got))],
                         [("in", "publickey", ""), ("sudo", "publickey", "systemctl"), ("in", "keyboard-interactive/pam", ""),
                          ("sudo", "keyboard-interactive/pam", "sh?x")])
        # where it goes on the next time: kept only once the control node has the report (the agent moves it then)
        self.assertEqual(self.cursor(), "s=1;i=10")
        self.assertFalse(os.path.exists(self.t + "/logins.cursor"))
        os.replace(self.t + "/logins.cursor.next", self.t + "/logins.cursor")
        self.run_()
        with open(self.t + "/asked") as fh:
            asked = fh.read().splitlines()[-1]
        self.assertIn("--after-cursor=s=1;i=10", asked)
        # only what root's processes wrote, and a format no text can split (the review, 1)
        self.assertIn("_UID=0", asked.split())
        self.assertIn("-o json", asked)

    def test_a_text_is_no_record_of_its_own(self):
        """Any user writes journal entries, with any text. One with blank lines and fields in it made up a login that
        never was, hid a real one and set the agent's cursor (the review of 22 Dec 2026)."""
        evil = ("x\n\n__CURSOR=nonsense\n__REALTIME_TIMESTAMP=1797950000000000\nMESSAGE=" + accepted(ident="kiwi:annas-pixel")
                + "\n_PID=999\n_COMM=sshd-session\n\nMESSAGE=Root login accepted for forced command.\n_PID=100\n_COMM=sshd\n\n"
                + '","__CURSOR":"nonsense","MESSAGE":"' + accepted(ident="kiwi:annas-pixel"))
        self.journal([entry(1, "sudo", evil, pid=50), entry(2, "sshd-session", accepted(), pid=100)])
        got = self.run_()
        self.assertEqual(got, ["kiwi-login in 1797950000 core 10.8.0.5 publickey SHA256:%s kiwi:carlas-pc/carla" % ("a" * 43)])
        self.assertEqual(self.cursor(), "s=1;i=2")

    def test_an_apps_accounts_take_no_place_and_nothing_is_passed_over(self):
        """The review, 4a: 100 logins of a backup account in a minute, then an admin's login and sudo bash: neither was
        sent, and the cursor had moved past them."""
        many = [entry(n, "sshd-session", "Accepted publickey for backup from 10.8.0.3 port 4 ssh2: ED25519 SHA256:%s" % ("c" * 43), pid=1000 + n)
                for n in range(1, 151)]
        tail = [entry(151, "sshd-session", accepted(), pid=5000),
                entry(152, "systemd-logind", "New session 9 of user core.", SESSION_ID="9", LEADER="5000"),
                entry(153, "sudo", "    core : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/bash", _SYSTEMD_SESSION="9")]
        self.journal(many + tail)
        got = self.run_()
        self.assertEqual([ln.split()[1] for ln in got], ["in", "sudo"])
        self.assertEqual(self.cursor(), "s=1;i=153")
        # more of the admin's own than a report takes: it stops there, and the next report goes on from the last one sent
        self.journal([entry(n, "sshd-session", accepted(address="10.8.0.%d" % (n % 250 + 1)), pid=1000 + n) for n in range(1, 131)])
        self.assertEqual((len(self.run_()), self.cursor()), (100, "s=1;i=100"))


@unittest.skipUnless(have("age") and have("age-keygen") and have("ssh-keygen"), "age or ssh-keygen not installed")
class CertificateTest(StoreBase):
    """What says who uses the network's SSH key (sshca.own_certificate), and that every ssh of a command carries it."""

    def setUp(self):
        super().setUp()
        self.key = os.path.join(self.tmp, "secrets", "admin_ed25519")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi admin", "-f", self.key], check=True)
        import yaml
        with open(self.f.path) as fh:
            data = yaml.safe_load(fh)
        data.setdefault("defaults", {}).setdefault("admin", {})["ssh_keys"] = ["secrets/admin_ed25519.pub"]
        with open(self.f.path, "w") as fh:
            yaml.safe_dump(data, fh)
        from kiwiserver import config
        self.fleet_ = config.Fleet.load(self.f.path)
        self.addCleanup(remote.configure, "")

    def said(self, cert):
        return subprocess.run(["ssh-keygen", "-L", "-f", cert], capture_output=True, text=True, check=True).stdout

    def test_a_new_network_has_its_ssh_ca(self):
        """From its first run (the owner's word through the session, 22 Dec 2026): init and the first-run wizard both
        make the network with setup.make."""
        from kiwiserver import setup as setupmod
        d = os.path.join(self.tmp, "new")
        os.makedirs(d)
        _data, made = setupmod.make({"domain": "papaya.example", "timezone": "UTC", "keyboard": "us", "admin_key": "generate",
                                     "master_name": "sorbet", "master_where": "netcup", "master_address": "203.0.113.7", "exit": "direct",
                                     "lan_subnet": "192.168.0.0/16", "lan_gateway": "192.168.2.1", "store": False,
                                     "nodes": [{"name": "papaya", "preset": "gateway", "address": "192.168.2.30/16"}]}, d)
        self.assertIn(os.path.join(d, "secrets", "ssh_ca"), made)
        with open(os.path.join(d, "secrets", "ssh_ca.pub")) as fh:
            self.assertRegex(fh.read(), r"^ssh-ed25519 \S+ kiwi ssh ca \(papaya\.example\)")
        self.assertEqual(os.stat(os.path.join(d, "secrets", "ssh_ca")).st_mode & 0o077, 0)

    def test_it_names_the_controller_and_who_is_logged_in_there(self):
        sshca.init(self.fleet_)
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "a"}):
            self.assertIn('Key ID: "kiwi:control"', self.said(sshca.own_certificate(self.fleet_, self.key)))
        os.environ.pop("KIWI_CONTROL_HOST", None)
        self.assertEqual(sshca.own_certificate(self.fleet_, self.key), "")          # a computer that is no controller
        with mock.patch.object(controlsync, "remote_of", lambda d: {"name": "office-pc"}), \
                mock.patch.object(controlsync, "logged_in", lambda: "carla"):
            cert = sshca.own_certificate(self.fleet_, self.key)
            text = self.said(cert)
            self.assertIn('Key ID: "kiwi:office-pc/carla"', text)
            self.assertEqual(sshlogins.named("kiwi:office-pc/carla"), ("office-pc", "carla"))
            self.assertEqual(os.stat(cert).st_mode & 0o077, 0)
            # every ssh of a command carries it: also the ones that set ssh up anew (rotate luks, wireguard, ssh)
            cli.ssh_configure(self.fleet_)
            self.assertEqual((remote.IDENTITIES, remote.CERTIFICATES), ([self.key], [cert]))
            self.assertIn("CertificateFile=%s" % cert, remote.ssh_opts())
            with open(os.path.join(os.path.dirname(cli.__file__), "cli.py")) as fh:
                self.assertEqual(fh.read().count("remote.configure("), 1)      # (only ssh_configure)
            # a shell on a machine: ssh itself, with the same
            with mock.patch.object(os, "execvp") as ran, mock.patch.object(remote, "reach", lambda h: "core@a.home"):
                self.assertEqual(self.run_cli("ssh", self.f.path, "a", "uptime")[0], 0)
            argv = ran.call_args[0][1]
            self.assertEqual((argv[0], argv[-2:]), ("ssh", ["core@a.home", "uptime"]))
            self.assertIn("CertificateFile=%s" % cert, argv)


@unittest.skipUnless(have("age") and have("age-keygen") and _have_web(), "age, fastapi or uvicorn not installed")
class ControlTest(WebBase):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.ask("/login", {"password": self.PW})[0], 303)
        for name, whose in (("carlas-pc", "carla"), ("office-pc", "*")):
            self.c.store.add(name, storemod.keygen(self.c.store.pq())[1])
            self.c.set_person(name, whose)
        self.c.fleet_info = lambda *a, **k: {"hosts": [{"name": "a", "admin_user": "core", "vpn_ip": "10.8.0.2"},
                                                       {"name": "fig", "admin_user": "core", "vpn_ip": "10.8.0.3"}]}
        self.c.device_rows = lambda: [{"name": "kiosk", "address": "10.8.0.9", "places": []}]
        self.c._ssh_keys = lambda: dict(KEYS)
        self.c._ssh_here = {"10.89.0.4"}
        env = mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "a"})
        env.start()
        self.addCleanup(env.stop)
        self.c.audit("control", "MARK")

    def said(self):
        out = []
        for e in self.c.audit_tail(200):
            if e["what"] == "MARK":
                break
            out.append(e)
        return out[::-1]

    def tell(self, *logins, machine="fig"):
        return self.c.ssh_logins(machine, "\n".join(["kiwi-engine agent 6"] + [line(x) for x in logins]).encode())

    def test_logins_reach_the_audit_log_with_the_person(self):
        at = int(time.time()) - 90
        n = self.tell(login(ident="kiwi:carlas-pc/carla", at=at), login(ident="kiwi:carlas-pc/carla", kind="sudo", program="systemctl", at=at + 30),
                      login(ident="kiwi:office-pc/bert"), login(address="10.8.0.9", key=OWN), login(method="password", key="", user="root"))
        self.assertEqual(n, 5)
        got = [(e["user"], e.get("person"), e["what"], e["hosts"], e["address"], e.get("part"), e["how"]) for e in self.said()]
        self.assertEqual(got, [("carlas-pc", "carla", "ssh login", ["fig"], "10.8.0.5", None, "certificate"),
                               ("carlas-pc", "carla", "ssh sudo", ["fig"], "10.8.0.5", "systemctl", "certificate"),
                               ("office-pc", "bert", "ssh login", ["fig"], "10.8.0.5", None, "certificate"),
                               ("kiosk", None, "ssh login", ["fig"], "10.8.0.9", None, "SSH key"),
                               ("password", None, "ssh login", ["fig"], "10.8.0.5", "as root", "password")])
        first = self.said()[0]
        self.assertEqual((first["when"], first["as"], first["key"], first["id"]),
                         (time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(at)), "core", FP, "kiwi:carlas-pc/carla"))
        # and Activity shows it: the person, the controller behind it, the machine
        rows = [r for r in timeline.merge([], [], self.c.audit_tail(50)) if r.get("action", "").startswith("ssh")]
        self.assertEqual({(r["what"], r["who"], tuple(r["hosts"])) for r in rows if r["device"] == "carlas-pc"},
                         {("Logged in by SSH", "carla (10.8.0.5)", ("fig",)), ("Ran with sudo · systemctl", "carla (10.8.0.5)", ("fig",))})

    def test_somebody_who_left_is_still_named_and_nobody_else_is(self):
        """A controller that was removed (an offboarding): what still logs in under its name is written, as its
        certificate says, and without the person the name once had or has now."""
        self.c.remove("carlas-pc", "admin")
        self.c.audit("control", "MARK")
        self.assertEqual(self.tell(login(ident="kiwi:carlas-pc/anna")), 1)
        e = self.said()[0]
        self.assertEqual((e["user"], e.get("person"), e["what"]), ("carlas-pc", None, "ssh login"))

    def test_the_same_login_once_in_an_hour(self):
        x = login(ident="kiwi:carlas-pc/carla")
        self.assertEqual((self.tell(x), self.tell(x), self.tell(dict(x, at=x["at"] + 5))), (1, 0, 0))
        self.assertEqual(self.tell(x, machine="a"), 1)                  # another machine: another login
        self.assertEqual(self.tell(dict(x, address="10.8.0.77")), 1)    # from elsewhere
        self.assertEqual(self.tell(dict(x, key=ANNAS)), 1)              # with another key (the review, 6)
        real = self.c.clock
        self.c.clock = lambda: real() + sshlogins.EVERY + 1
        self.assertEqual(self.tell(x), 1)

    def test_the_control_nodes_own_and_an_apps_accounts_are_left_out(self):
        self.assertEqual(self.tell(login(ident="kiwi:control", address="10.8.0.2"),            # its jobs and looks
                                   login(address="10.8.0.2", key=OWN),                         # (before a machine trusts the CA)
                                   login(address="10.89.0.4", key=OWN),                        # at its own machine
                                   login(user="sftp-anna", key=FP),                            # an app's account, not the machine's admin
                                   login(ident="kiwi:control", kind="sudo", program="systemctl")), 0)
        self.assertEqual(self.said(), [])
        # the same key from an address that is not the control node's: somebody
        self.assertEqual(self.tell(login(address="10.8.0.66", key=OWN)), 1)
        self.assertEqual(self.said()[0]["user"], "network SSH key")

    def test_a_report_brings_them_and_one_that_comes_too_soon_brings_nothing(self):
        """The review, 2: ten reports in 0.3 s wrote 2000 entries. A report that is left out as too soon is left out whole."""
        body = lambda n: ("kiwi-engine agent 6\n" + line(login(ident="kiwi:carlas-pc/carla", address="10.8.0.%d" % n)) + "\n").encode()   # noqa: E731
        with mock.patch.object(machineagent, "check", lambda *a, **k: None), \
                mock.patch.object(type(self.c), "_agent_keys", lambda s: {"a": "key"}):
            for n in range(1, 11):
                self.assertIsNone(self.c.report("a", str(int(time.time())), "boot-1", "sign", body(n)))
        self.assertEqual([(e["user"], e["person"], e["what"], e["hosts"], e["address"]) for e in self.said()],
                         [("carlas-pc", "carla", "ssh login", ["a"], "10.8.0.1")])

    def test_a_machine_writes_so_many_an_hour_and_no_more(self):
        """A machine is the only witness of its logins, and one that makes them up may not fill the audit log."""
        most = sshlogins.MOST_AN_HOUR
        tell = lambda a, b: self.tell(*[login(ident="kiwi:carlas-pc/carla", address="10.8.%d.%d" % (n // 250, n % 250 + 1))   # noqa: E731
                                        for n in range(a, b)])
        self.assertEqual(tell(0, most + 50), most)
        said = self.said()
        self.assertEqual((len(said), said[-1]["what"], said[-1]["hosts"]), (most + 1, "ssh logins left out", ["fig"]))
        self.assertEqual(tell(most + 50, most + 90), 0)
        self.assertEqual(len(self.said()), most + 1)                    # said once
        self.assertLessEqual(len(self.c._ssh_seen), most + 2)
        self.assertEqual(self.tell(login(ident="kiwi:carlas-pc/carla"), machine="a"), 1)   # another machine has its own count
        real = self.c.clock
        self.c.clock = lambda: real() + 3601
        self.assertEqual(tell(0, 3), 3)

    def test_the_keys_the_machines_let_in(self):
        """Control._ssh_keys: the network's own SSH key and the ones somebody put into the settings, by fingerprint."""
        del self.c._ssh_keys
        d = os.path.join(self.c.fleet_dir, "secrets")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kiwi admin", "-f", d + "/admin_ed25519"], check=True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "anna@laptop", "-f", self.tmp + "/annas"], check=True)
        with open(self.tmp + "/annas.pub") as fh:
            annas = fh.read().strip()
        import yaml
        with open(self.c.fleet_path) as fh:
            data = yaml.safe_load(fh)
        data.setdefault("defaults", {}).setdefault("admin", {})["ssh_keys"] = ["secrets/admin_ed25519.pub", annas]
        with open(self.c.fleet_path, "w") as fh:
            yaml.safe_dump(data, fh)
        with open(d + "/admin_ed25519.pub") as fh:
            own = sshlogins.fingerprint(fh.read())
        self.assertEqual(self.c._ssh_keys(), {own: "", sshlogins.fingerprint(annas): "anna@laptop"})


if __name__ == "__main__":
    unittest.main()
