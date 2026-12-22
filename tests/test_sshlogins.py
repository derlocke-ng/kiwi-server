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
                          "kiwi-login sudo 1797950000 $(id) core 10.8.0.5 publickey -",      # no program's name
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

    def test_who_it_was(self):
        who = lambda x: sshlogins.who(x, {"carlas-pc", "office-pc", "annas-pixel"},     # noqa: E731
                                      {"carlas-pc": "carla", "office-pc": "*", "annas-pixel": "anna", "thinkpad": "-"},
                                      {"10.8.0.7": "annas-pixel", "10.8.0.9": "kiosk"}, KEYS)
        # the certificate names the controller; its person is the control node's word, not the certificate's
        self.assertEqual(who(login(ident="kiwi:carlas-pc")), ("carlas-pc", "carla", "certificate"))
        self.assertEqual(who(login(ident="kiwi:carlas-pc/mallory")), ("carlas-pc", "carla", "certificate"))
        # a shared computer: whoever is logged in there, as its certificate says
        self.assertEqual(who(login(ident="kiwi:office-pc/bert")), ("office-pc", "bert", "certificate"))
        self.assertEqual(who(login(ident="kiwi:office-pc")), ("office-pc", "", "certificate"))
        # a controller that is none (any more): named as it says, and nobody's
        self.assertEqual(who(login(ident="kiwi:gone-pc/carla")), ("gone-pc", "", "certificate"))
        # no certificate: the device at that address on the VPN, and its person when it is a controller
        self.assertEqual(who(login(address="10.8.0.7", key=OWN)), ("annas-pixel", "anna", "SSH key"))
        self.assertEqual(who(login(address="10.8.0.9", key=OWN)), ("kiosk", "", "SSH key"))
        # else the key's name, the network's own key, any other key, a password
        self.assertEqual(who(login(key=ANNAS)), ("anna@laptop", "", "SSH key"))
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


EXPORT = """\
__CURSOR=s=1;i=1
__REALTIME_TIMESTAMP=1797950000123456
MESSAGE=Accepted publickey for core from 10.8.0.5 port 51234 ssh2: ED25519-CERT SHA256:%(fp)s ID kiwi:carlas-pc/carla (serial 0) CA ED25519 SHA256:%(ca)s
_PID=100
_COMM=sshd-session

__CURSOR=s=1;i=2
__REALTIME_TIMESTAMP=1797950001123456
MESSAGE=New session 7 of user core.
SESSION_ID=7
LEADER=100
_PID=1
_COMM=systemd-logind

__CURSOR=s=1;i=3
__REALTIME_TIMESTAMP=1797950060123456
MESSAGE=    core : TTY=pts/0 ; PWD=/var/home/core ; USER=root ; COMMAND=/usr/bin/systemctl restart sshd
_SYSTEMD_SESSION=7
_PID=140
_COMM=sudo

__CURSOR=s=1;i=4
__REALTIME_TIMESTAMP=1797950061123456
MESSAGE=    core : TTY=pts/0 ; PWD=/var/home/core ; USER=root ; COMMAND=/usr/bin/systemctl status sshd
_SYSTEMD_SESSION=7
_PID=141
_COMM=sudo

__CURSOR=s=1;i=5
__REALTIME_TIMESTAMP=1797950062123456
MESSAGE=    core : PWD=/var/home/core ; USER=root ; COMMAND=/bin/sh -c true
_SYSTEMD_SESSION=7
_PID=142
_COMM=sudo

__CURSOR=s=1;i=6
__REALTIME_TIMESTAMP=1797950100123456
MESSAGE=Root login accepted for forced command.
_PID=200
_COMM=sshd-session

__CURSOR=s=1;i=7
__REALTIME_TIMESTAMP=1797950100223456
MESSAGE=Accepted publickey for root from 10.8.0.3 port 40000 ssh2: ED25519 SHA256:%(ca)s
_PID=200
_COMM=sshd-session

__CURSOR=s=1;i=8
__REALTIME_TIMESTAMP=1797950200123456
MESSAGE=Accepted password for core from 192.168.2.9 port 2222 ssh2
_PID=300
_COMM=sshd-session
"""


@unittest.skipUnless(have("bash") and have("awk"), "bash or awk not installed")
class AgentTest(unittest.TestCase):
    """The machine's side (machineagent.SCRIPT, logins): its journal's lines as the report's."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fn = re.search(r"^logins\(\) \{.*?^\}$", machineagent.SCRIPT, re.S | re.M).group(0)
        os.makedirs(self.t + "/bin")
        with open(self.t + "/export", "w") as fh:
            fh.write(EXPORT % {"fp": "a" * 43, "ca": "c" * 43})
        with open(self.t + "/bin/journalctl", "w") as fh:
            fh.write('#!/bin/sh\necho "$@" >> "%s/asked"\ncat "%s/export"\n' % (self.t, self.t))
        os.chmod(self.t + "/bin/journalctl", 0o755)

    def run_(self):
        r = subprocess.run(["bash", "-c", 'st="%s"; %s\nlogins' % (self.t, self.fn)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=self.t + "/bin" + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def test_the_agent_script_still_parses(self):
        path = self.t + "/agent.sh"
        with open(path, "w") as fh:
            fh.write(machineagent.SCRIPT)
        self.assertEqual(subprocess.run(["bash", "-n", path], capture_output=True, text=True).stderr, "")
        if have("shellcheck"):
            with open(self.t + "/logins.sh", "w") as fh:
                fh.write("#!/bin/bash\nst=/x\n" + self.fn + "\nlogins\n")
            r = subprocess.run(["shellcheck", "-S", "warning", "-s", "bash", self.t + "/logins.sh"], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_logins_and_sudo_at_a_terminal(self):
        who = "core 10.8.0.5 publickey SHA256:%s kiwi:carlas-pc/carla" % ("a" * 43)
        self.assertEqual(self.run_(), ["kiwi-login in 1797950000 " + who,
                                       "kiwi-login sudo 1797950060 systemctl " + who,      # a program once, not what a tool runs
                                       "kiwi-login in 1797950200 core 192.168.2.9 password -"])
        self.assertEqual([x["id"] for x in sshlogins.parse("\n".join(self.run_()))][:1], ["kiwi:carlas-pc/carla"])
        # where it goes on the next time: kept only once the control node has the report (the agent moves it then)
        with open(self.t + "/logins.cursor.next") as fh:
            self.assertEqual(fh.read().strip(), "s=1;i=8")
        self.assertFalse(os.path.exists(self.t + "/logins.cursor"))
        os.replace(self.t + "/logins.cursor.next", self.t + "/logins.cursor")
        self.run_()
        with open(self.t + "/asked") as fh:
            self.assertIn("--after-cursor=s=1;i=8", fh.read().splitlines()[-1])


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

    def test_it_names_the_controller_and_who_is_logged_in_there(self):
        self.assertEqual(sshca.own_certificate(self.fleet_, self.key), "")          # no SSH CA: the key alone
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

    def test_a_report_brings_them_also_one_that_comes_too_soon(self):
        body = ("kiwi-engine agent 6\n" + line(login(ident="kiwi:carlas-pc/carla")) + "\n").encode()
        with mock.patch.object(machineagent, "check", lambda *a, **k: None), \
                mock.patch.object(type(self.c), "_agent_keys", lambda s: {"a": "key"}):
            self.c._reported_at["a"] = self.c.clock()              # its last report was a moment ago
            self.c._engine_said["a"] = __import__("kiwiserver.pieces", fromlist=["said"]).said(body)
            self.assertIsNone(self.c.report("a", str(int(time.time())), "boot-1", "sign", body))
        self.assertEqual([(e["user"], e["person"], e["what"], e["hosts"]) for e in self.said()],
                         [("carlas-pc", "carla", "ssh login", ["a"])])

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
