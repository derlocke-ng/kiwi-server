"""SSH logins by person (backlog 184, step 3): what a machine's agent tells of its journal, who the control node says it
was, and what it leaves out."""
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from test_kiwiserver import StoreBase, WebBase, _have_web, have  # noqa: E402
from kiwiserver import cli, controlsync, machineagent, remote, sshca, sshlogins, store as storemod, timeline, ui  # noqa: E402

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
        body = "\n".join(["kiwi-engine agent 8",
                          "kiwi-login in 1797950000 core 10.8.0.5 publickey %s kiwi:carlas-pc/carla" % FP,
                          "kiwi-login sudo 1797950060 systemctl core 10.8.0.5 publickey %s kiwi:carlas-pc/carla" % FP,
                          "kiwi-login in 1797950100 core 192.168.2.9 password -",
                          "kiwi-login out 1797950000 core 10.8.0.5 publickey -",             # no line of a login
                          # a key signed for somebody (sshca sign): its identity has spaces, and it is a login like any
                          "kiwi-login in 1797950200 core 10.8.0.5 publickey %s core (id_ed25519.pub)" % FP]).encode()
        got = sshlogins.parse(body)
        self.assertEqual([(x["kind"], x["at"], x["program"], x["user"], x["address"], x["method"], x["key"], x["id"]) for x in got],
                         [("in", 1797950000, "", "core", "10.8.0.5", "publickey", FP, "kiwi:carlas-pc/carla"),
                          ("sudo", 1797950060, "systemctl", "core", "10.8.0.5", "publickey", FP, "kiwi:carlas-pc/carla"),
                          ("in", 1797950100, "", "core", "192.168.2.9", "password", "", ""),
                          ("in", 1797950200, "", "core", "10.8.0.5", "publickey", FP, "core (id_ed25519.pub)")])
        self.assertEqual(sshlogins.parse(b"kiwi-engine agent 8\n"), [])
        # no line is dropped for what its method or its program is called (the review, 4b)
        got = sshlogins.parse("kiwi-login in 1 core 10.8.0.5 keyboard-interactive/pam -\nkiwi-login sudo 2 bash~ core 10.8.0.5 publickey -\n"
                              "kiwi-login sudo 3 $(id) core 10.8.0.5 publickey -")
        self.assertEqual([(x["method"], x["program"]) for x in got],
                         [("keyboard-interactive/pam", ""), ("publickey", "bash?"), ("publickey", "??id?")])
        # the agent says once that it lost its place in the journal
        self.assertEqual([(x["kind"], x["at"]) for x in sshlogins.parse("kiwi-login lost 1797950300")], [("lost", 1797950300)])

    def test_3_no_login_is_left_out_for_the_shape_of_its_line(self):
        """The second review, 3: sshd names a neighbour on the machine's LAN as fe80::…%enp1s0, and that login was in no
        log. A login's line is written with what could be read of it, whatever it looks like."""
        read = lambda text: [(x["at"], x["user"], x["address"], x["method"], x["key"]) for x in sshlogins.parse(text)]   # noqa: E731
        self.assertEqual(read("kiwi-login in 1797950000 core fe80::5054:ff:fe12:3456%%enp1s0 publickey %s\n"
                              "kiwi-login in 1797950001 core fe80::1%%eth0.100 password -" % FP),
                         [(1797950000, "core", "fe80::5054:ff:fe12:3456%enp1s0", "publickey", FP),
                          (1797950001, "core", "fe80::1%eth0.100", "password", "")])
        self.assertEqual(read("kiwi-login in 1797950000 core fe80::1%eth0;x,y publickey -"),
                         [(1797950000, "core", "fe80::1%eth0?x?y", "publickey", "")])
        self.assertEqual(read("kiwi-login in soon core;rm [10.8.0.5] Public_Key! MD5:aa:bb"),
                         [(0, "core?rm", "?10.8.0.5?", "?ublic??ey?", "MD5:aa:bb")])
        self.assertEqual(read("kiwi-login in 1797950000 core"), [(1797950000, "core", "?", "?", "")])
        self.assertEqual(read("kiwi-login in ² core 10.8.0.5 publickey -\nkiwi-login in " + "9" * 5000 + " core 10.8.0.5 publickey -"),
                         [(0, "core", "10.8.0.5", "publickey", ""), (0, "core", "10.8.0.5", "publickey", "")])
        got = sshlogins.parse("kiwi-login sudo 1797950000")
        self.assertEqual([(x["kind"], x["program"], x["user"], x["address"]) for x in got], [("sudo", "?", "?", "?")])
        long = sshlogins.parse("kiwi-login in 1 %s %s %s %s" % ("u" * 99, "1" * 99, "m" * 99, "k" * 99))[0]
        self.assertEqual([len(long[k]) for k in ("user", "address", "method", "key")], [32, 61, 40, 67])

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
        # a key's name is its line's last words, which whoever made the key chose: one that is somebody else's name here
        # (the audit log's own, an account, a controller, a device) is not written as who it was (the second review, 6)
        for name in ("admin", "control", "Admin", "account:carla", "carlas-pc", "kiosk", "network SSH key", "password"):
            self.assertEqual(sshlogins.who(login(key=FP), {"carlas-pc"}, {"carlas-pc": "carla"}, {"10.8.0.9": "kiosk"}, {FP: name},
                                           reserved=("admin", "control", "scim")), ("SSH key", "", "SSH key"), name)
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


class FoldTest(unittest.TestCase):
    """What a list for people shows of the SSH logins (timeline.fold): the audit log keeps every entry."""

    def said(self, hour, minute, what="ssh login", user="carlas-pc", person="carla", host="fig", **more):
        return dict({"time": "2026-12-22T%02d:%02d:00+0100" % (hour, minute), "user": user, "person": person, "what": what,
                     "hosts": [host], "address": "10.8.0.5", "how": "certificate", "as": "core"}, **more)

    def test_one_row_per_person_address_machine_and_hour(self):
        """The second review: one machine at its 60 entries an hour filled the Activity page's 200 lines in 3.3 hours."""
        log = [self.said(11, 5),                                                # the newest first, as the tail gives it
               {"time": "2026-12-22T10:59:00+0100", "user": "admin", "what": "login", "address": "10.8.0.9"},
               self.said(10, 50, what="ssh sudo", part="vi"),
               self.said(10, 40, address="192.168.2.7"),
               self.said(10, 31, what="ssh sudo", part="systemctl"), self.said(10, 30),
               self.said(10, 20, host="olive"), self.said(10, 10, user="office-pc", person="bert"),
               self.said(10, 9, **{"as": "root", "part": "as root"}), self.said(10, 8, what="ssh sudo", part="systemctl"),
               self.said(10, 7, what="ssh sudo", part="bash"), self.said(10, 6, what="ssh sudo", part="less"),
               {"time": "2026-12-22T10:05:00+0100", "user": "control", "what": "ssh logins left out", "hosts": ["fig"],
                "part": "more than 60 in an hour: the rest is in its journal"}]
        got = timeline.fold(log)
        self.assertEqual([(e["what"], e.get("person") or e["user"], e.get("hosts"), e["time"][11:16], e.get("count")) for e in got],
                         [("ssh login", "carla", ["fig"], "11:05", 1), ("login", "admin", None, "10:59", None),
                          ("ssh sudo", "carla", ["fig"], "10:50", 5), ("ssh login", "carla", ["fig"], "10:40", 1),
                          ("ssh login", "carla", ["fig"], "10:30", 1),
                          ("ssh login", "carla", ["olive"], "10:20", 1), ("ssh login", "bert", ["fig"], "10:10", 1),
                          ("ssh login", "carla", ["fig"], "10:09", 1), ("ssh logins left out", "control", ["fig"], "10:05", None)])
        self.assertEqual(len(log), 13)                                          # (the log's own entries are not changed)
        self.assertNotIn("count", log[0])
        self.assertEqual(timeline.fold(got), got)                               # folded once more: the same
        rows = {(r["what"], r["who"], r["time"][11:16]) for r in timeline.merge([], [], log) if r["action"].startswith("ssh")}
        self.assertEqual(rows, {("Logged in by SSH", "carla (10.8.0.5)", "11:05"),
                                ("Ran with sudo · vi, systemctl, bash +1", "carla (10.8.0.5)", "10:50"),
                                ("Logged in by SSH", "carla (192.168.2.7)", "10:40"), ("Logged in by SSH", "carla (10.8.0.5)", "10:30"),
                                ("Logged in by SSH", "carla (10.8.0.5)", "10:20"), ("Logged in by SSH", "bert (10.8.0.5)", "10:10"),
                                ("Logged in by SSH · as root", "carla (10.8.0.5)", "10:09"),
                                ("SSH logins left out · more than 60 in an hour: the rest is in its journal", "control", "10:05")})
        sudo = next(r for r in timeline.merge([], [], log) if r["action"] == "ssh sudo")
        self.assertEqual(sudo["detail"], "vi, systemctl, bash, less")            # what the row has no room for: every program
        shown = next(r for p in ui.audit_log([sudo])["parts"] for r in p.get("rows") or [] if r["title"].startswith("Ran with sudo"))
        self.assertIn("Programs: vi, systemctl, bash, less.", shown["info"])

    def test_every_address_and_every_key_is_shown(self):
        """`SSH key`, `password` and `network SSH key` are nobody's name: each address is a row, and each key."""
        a, b = "SHA256:" + "a" * 43, "SHA256:" + "b" * 43
        for user, how in (("SSH key", "SSH key"), ("password", "password"), ("network SSH key", "SSH key")):
            log = [self.said(10, 40, user=user, person="", address="203.0.113.50", how=how),
                   self.said(10, 30, user=user, person="", address="192.168.2.9", how=how),
                   self.said(10, 20, user=user, person="", address="192.168.2.9", how=how)]
            rows = [(r["what"], r["who"], r["time"][11:16]) for r in timeline.merge([], [], log)]
            self.assertEqual(rows, [("Logged in by SSH", "%s (203.0.113.50)" % user, "10:40"),
                                    ("Logged in by SSH · 2 times", "%s (192.168.2.9)" % user, "10:30")])
        log = [self.said(10, 40, user="SSH key", person="", address="192.168.2.9", key=b), self.said(10, 30, user="SSH key", person="", address="192.168.2.9", key=a),
               self.said(10, 20, user="SSH key", person="", address="192.168.2.9", key=b)]
        rows = timeline.merge([], [], log)
        self.assertEqual([(r["what"], r["who"], r["detail"]) for r in rows],
                         [("Logged in by SSH · 2 times", "SSH key (192.168.2.9)", "Key " + b), ("Logged in by SSH", "SSH key (192.168.2.9)", "Key " + a)])
        # and the page has the key whole, behind the row's ⓘ
        shown = [x for p in ui.audit_log(rows)["parts"] for x in p.get("rows") or [] if x["title"].startswith("Logged in")]
        self.assertEqual([x["info"] for x in shown], ["Key %s." % b, "Key %s." % a])
        # whose key it is known is named: the key is no part of the row
        self.assertEqual([r["detail"] for r in timeline.merge([], [], [self.said(10, 40, key=a), self.said(10, 30, key=b)])], [""])


def entry(n, comm, message, at=1797950000, uid=0, **more):
    """One line of `journalctl -o json`. `uid`: whose process wrote it, as journald itself says (_UID): sshd's monitor
    and logind are root's, sudo writes with the user id of who called it."""
    if comm == "sudo":
        more.setdefault("_EXE", "/usr/bin/sudo")
    return json.dumps(dict({"__CURSOR": "s=1;i=%d" % n, "__REALTIME_TIMESTAMP": "%d123456" % at, "MESSAGE": message,
                            "_PID": str(more.pop("pid", 100 + n)), "_COMM": comm, "_UID": str(uid)}, **more),
                      separators=(",", ":") if n % 2 else (", ", " : "))      # (as journalctl writes it, now and before)


def accepted(user="core", address="10.8.0.5", ident="kiwi:carlas-pc/carla"):
    return "Accepted publickey for %s from %s port 51234 ssh2: ED25519-CERT SHA256:%s ID %s (serial 0) CA ED25519 SHA256:%s" % (
        user, address, "a" * 43, ident, "c" * 43)


def sudo(command, tty="TTY=pts/0 ; ", pwd="/var/home/core"):
    return "    core : %sPWD=%s ; USER=root ; COMMAND=%s" % (tty, pwd, command)


JOURNAL = [
    entry(1, "sshd-session", accepted(), pid=100),
    entry(2, "systemd-logind", "New session 7 of user core.", at=1797950001, SESSION_ID="7", LEADER="100"),
    entry(3, "sudo", sudo("/usr/bin/systemctl restart sshd"), at=1797950060, uid=1000, _SYSTEMD_SESSION="7"),
    entry(4, "sudo", sudo("/usr/bin/systemctl status sshd"), at=1797950061, uid=1000, _SYSTEMD_SESSION="7"),
    entry(5, "sudo", sudo("/bin/sh -c true", tty=""), at=1797950062, uid=1000, _SYSTEMD_SESSION="7"),
    entry(6, "sshd-session", "Root login accepted for forced command.", at=1797950100, pid=200),
    entry(7, "sshd-session", "Accepted publickey for root from 10.8.0.3 port 40000 ssh2: ED25519 SHA256:%s" % ("c" * 43), at=1797950100, pid=200),
    entry(8, "sshd-session", "Accepted keyboard-interactive/pam for core from 192.168.2.9 port 2222 ssh2", at=1797950200, pid=300),
    entry(9, "systemd-logind", "New session 8 of user core.", at=1797950201, SESSION_ID="8", LEADER="300"),
    entry(10, "sudo", sudo("./sh,x", tty="TTY=pts/1 ; ", pwd="/tmp"), at=1797950202, uid=1000, _SYSTEMD_SESSION="8"),
]
# the stand-in for journalctl: what it was asked, then the journal's lines. A match for root's entries is kept as the
# real one keeps it (the second review, 1: the stand-in took no notice of it, and the test's sudo entries were root's)
STAND_IN = """#!/bin/sh
echo "$@" >> "%(t)s/asked"
case " $* " in
    *" --after-cursor=refused "*) echo "Failed to seek to cursor: Invalid argument" >&2; exit 1 ;;
    *" _UID=0 "*) grep -E '"_UID" ?: ?"0"' "%(t)s/journal"; exit 0 ;;
esac
cat "%(t)s/journal"
"""


class AgentBase(unittest.TestCase):
    """The machine's side (machineagent.SCRIPT, logins): its journal's lines as the report's."""

    def setUp(self):
        self.t = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.t, True)
        self.fn = re.search(r"^logins\(\) \{.*?^\}$", machineagent.SCRIPT, re.S | re.M).group(0)
        self.taken_ = re.search(r"^logins_taken\(\) \{.*?^\}$", machineagent.SCRIPT, re.S | re.M)
        os.makedirs(self.t + "/bin")

    def run_(self, admin="core"):
        r = subprocess.run(["bash", "-c", 'st="%s"; ADMIN="%s"; %s\nlogins' % (self.t, admin, self.fn)], capture_output=True, text=True,
                           env=dict(os.environ, PATH=self.t + "/bin" + os.pathsep + os.environ["PATH"]))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.splitlines()

    def taken(self):
        """The control node took the report: what the agent does then (logins_taken)."""
        self.assertTrue(self.taken_, "the agent has no logins_taken")
        r = subprocess.run(["bash", "-c", 'st="%s"; %s\nlogins_taken' % (self.t, self.taken_.group(0))], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def cursor(self, name="logins.cursor.next"):
        with open(os.path.join(self.t, name)) as fh:
            return fh.read().strip()

    def asked(self):
        with open(self.t + "/asked") as fh:
            return fh.read().splitlines()


@unittest.skipUnless(have("bash") and have("awk"), "bash or awk not installed")
class AgentTest(AgentBase):
    def setUp(self):
        super().setUp()
        self.journal(JOURNAL)
        with open(self.t + "/bin/journalctl", "w") as fh:
            fh.write(STAND_IN % {"t": self.t})
        os.chmod(self.t + "/bin/journalctl", 0o755)

    def journal(self, lines, end="\n"):
        with open(self.t + "/journal", "w") as fh:
            fh.write("\n".join(lines) + end)

    def test_the_agent_script_still_parses(self):
        path = self.t + "/agent.sh"
        with open(path, "w") as fh:
            fh.write(machineagent.SCRIPT)
        self.assertEqual(subprocess.run(["bash", "-n", path], capture_output=True, text=True).stderr, "")
        if have("shellcheck"):
            with open(self.t + "/logins.sh", "w") as fh:
                fh.write("#!/bin/bash\nst=/x\nADMIN=core\n" + self.fn + "\n" + self.taken_.group(0) + "\nlogins\nlogins_taken\n")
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
        self.taken()
        self.run_()
        asked = self.asked()[-1]
        self.assertIn("--after-cursor=s=1;i=10", asked)
        # a format no text can split (the review, 1), and whose process wrote each entry: journald's own word
        self.assertIn("-o json", asked)
        self.assertRegex(asked, r"--output-fields=\S*\b_UID\b")
        self.assertNotIn("_UID=0", asked.split())       # (sudo's entries are not root's: the second review, 1)

    def test_1_sshd_and_logind_count_only_as_root_and_sudo_by_its_session(self):
        """The second review, 1: sudo writes its journal entries with the user id of who called it, and the agent asked
        for root's entries only: no sudo run ever came from a real machine. Now sshd's and logind's lines count only
        from root, and a sudo line belongs to a login through its session, which journald sets."""
        self.journal([
            entry(1, "sshd-session", accepted(), pid=100),
            entry(2, "systemd-logind", "New session 7 of user core.", SESSION_ID="7", LEADER="100"),
            entry(3, "sudo", sudo("/usr/bin/bash"), uid=1000, _SYSTEMD_SESSION="7"),
            # what another user of the machine writes: a login that never was, under sshd's name
            entry(4, "sshd-session", accepted(address="10.8.0.7", ident="kiwi:annas-pixel"), uid=1001, pid=556),
            # a session of their own tied to carla's login (SESSION_ID and LEADER are the writer's own fields), and a
            # program called sudo in it
            entry(5, "systemd-logind", "New session 9 of user core.", uid=1001, SESSION_ID="9", LEADER="100"),
            entry(6, "sudo", sudo("/usr/bin/shred"), uid=1001, _SYSTEMD_SESSION="9"),
            # and a forced command they say root's backup login had: carla's next login would be left out with it
            entry(7, "sshd-session", "Root login accepted for forced command.", uid=1001, pid=700),
            entry(8, "sshd-session", accepted(address="10.8.0.6"), pid=700)])
        who = "core 10.8.0.5 publickey SHA256:%s kiwi:carlas-pc/carla" % ("a" * 43)
        self.assertEqual(self.run_(), ["kiwi-login in 1797950000 " + who, "kiwi-login sudo 1797950000 bash " + who,
                                       "kiwi-login in 1797950000 " + who.replace("10.8.0.5", "10.8.0.6")])

    def test_sudo_in_a_real_session(self):
        self.journal(JOURNAL[:3] + [
            entry(4, "sudo", sudo("/bin/other"), uid=1000, _SYSTEMD_SESSION="7", _EXE="/home/core/sudo"),
            entry(5, "sudo", sudo("/bin/root"), _SYSTEMD_SESSION="7", _EXE=""),
            entry(6, "sudo", sudo("/bin/short"), uid=1000, _SYSTEMD_SESSION="7", _EXE="")])
        self.assertEqual([x.split()[3] for x in self.run_() if x.startswith("kiwi-login sudo ")], ["systemctl", "root", "short"])
        self.assertIn("_EXE", self.asked()[0])

    def test_a_text_is_no_record_of_its_own(self):
        """Any user writes journal entries, with any text. One with blank lines and fields in it made up a login that
        never was, hid a real one and set the agent's cursor (the review of 22 Dec 2026)."""
        evil = ("x\n\n__CURSOR=nonsense\n__REALTIME_TIMESTAMP=1797950000000000\nMESSAGE=" + accepted(ident="kiwi:annas-pixel")
                + "\n_PID=999\n_COMM=sshd-session\n\nMESSAGE=Root login accepted for forced command.\n_PID=100\n_COMM=sshd\n\n"
                + '","__CURSOR":"nonsense","_UID":"0","MESSAGE":"' + accepted(ident="kiwi:annas-pixel"))
        self.journal([entry(1, "sudo", evil, uid=1001, pid=50), entry(2, "sshd-session", accepted(), pid=100)])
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
                entry(153, "sudo", sudo("/usr/bin/bash", pwd="/"), uid=1000, _SYSTEMD_SESSION="9")]
        self.journal(many + tail)
        got = self.run_()
        self.assertEqual([ln.split()[1] for ln in got], ["in", "sudo"])
        self.assertEqual(self.cursor(), "s=1;i=153")
        # more of the admin's own than a report takes: it stops there, and the next report goes on from the last one sent
        self.journal([entry(n, "sshd-session", accepted(address="10.8.0.%d" % (n % 250 + 1)), pid=1000 + n) for n in range(1, 131)])
        self.assertEqual((len(self.run_()), self.cursor()), (100, "s=1;i=100"))

    def test_7_a_line_that_was_cut_off_is_no_entry(self):
        """The second review, 7: journalctl is stopped after 15 seconds, and what it had written then may end inside a
        line. The cursor of half a line was kept; journalctl refuses such a one every time, and no login came from
        that machine again. Only a whole line counts; the next report begins with the one that was cut."""
        whole = [entry(1, "sshd-session", accepted(), pid=100)]
        for cut in ('{"__CURSOR":"s=48a5d04978884a56928d1635048a0bbd;i=2;b=0123456789ab',                # inside the cursor
                    '{"__CURSOR":"s=1;i=2","_UID":"0","_COMM":"sshd-session","_PID":"7","__REALTIME_TIMESTAMP":"1797950000123456",'
                    '"MESSAGE":"Accepted publickey for core from 10.8.0.9 port 1 ssh2: ED25519 SHA256:%s {x}' % ("a" * 43),   # in a text, after a }
                    '{"__CURSOR":"s=1;i=2","MESSAGE":"x","_UID":"0"',                                     # before its end
                    '{"__CURSOR":"s=1;i=2","MESSAGE":"a \\"quoted\\" } text\\\\'):                         # after a \ in a text
            self.journal(whole + [cut], end="")
            self.assertEqual((len(self.run_()), self.cursor()), (1, "s=1;i=1"), cut)
        # a whole line with all of that in its text is one
        self.journal(whole + [entry(2, "sudo", 'a "quoted" } text\\', uid=1000), entry(3, "sudo", "{x}", uid=1000)])
        self.assertEqual((len(self.run_()), self.cursor()), (1, "s=1;i=3"))

    def test_7_a_cursor_journalctl_refuses_is_dropped_and_said_once(self):
        """And one that is refused all the same (a file cut by a power cut, another journal): the agent begins without
        it, from when it was written, and says once that logins may be missing."""
        with open(self.t + "/logins.cursor", "w") as fh:
            fh.write("refused\n")
        then = int(time.time()) - 7200
        os.utime(self.t + "/logins.cursor", (then, then))
        got = self.run_()
        self.assertEqual([ln.split()[:2] for ln in got], [["kiwi-login", "in"], ["kiwi-login", "sudo"], ["kiwi-login", "in"],
                                                          ["kiwi-login", "sudo"], ["kiwi-login", "lost"]])
        self.assertAlmostEqual(int(got[-1].split()[2]), time.time(), delta=60)
        self.assertIn("--after-cursor=refused", self.asked()[-2])
        self.assertIn("--since @%d" % then, self.asked()[-1])
        self.assertFalse(os.path.exists(self.t + "/logins.cursor"))
        self.assertEqual(self.cursor(), "s=1;i=10")
        # the control node did not take that report: said again, and from the same place
        self.assertEqual(self.run_()[-1].split()[:2], ["kiwi-login", "lost"])
        self.assertIn("--since @%d" % then, self.asked()[-1])
        # it took this one: from the new cursor on, and nothing more is said
        self.taken()
        self.assertEqual(self.cursor("logins.cursor"), "s=1;i=10")
        self.journal([])                                # (nothing new since)
        self.assertEqual(self.run_(), [])
        self.assertIn("--after-cursor=s=1;i=10", self.asked()[-1])
        # another failure of journalctl (no journal here) drops no cursor
        with open(self.t + "/bin/journalctl", "w") as fh:
            fh.write("#!/bin/sh\necho 'No journal files were found.' >&2\nexit 1\n")
        self.assertEqual(self.run_(), [])
        self.assertEqual(self.cursor("logins.cursor"), "s=1;i=10")


JOURNALCTL = shutil.which("journalctl") or ""
JOURNAL_REMOTE = next((p for p in ("/usr/lib/systemd/systemd-journal-remote", "/lib/systemd/systemd-journal-remote") if os.path.isfile(p)), "")


@unittest.skipUnless(have("bash") and have("awk") and JOURNALCTL and JOURNAL_REMOTE, "journalctl or systemd-journal-remote not installed")
class RealJournalTest(AgentBase):
    """The same against the real journalctl, reading a journal file that systemd-journal-remote made of entries with
    the fields journald gives them on a machine (the second review, 22 Dec 2026: the stand-in's sudo entries were
    root's, and a real machine's never are)."""
    BOOT = "0123456789abcdef0123456789abcdef"

    def setUp(self):
        super().setUp()
        self.n = 0
        self.began = int(time.time()) - 30          # (the first look reads the last minute)
        with open(self.t + "/bin/journalctl", "w") as fh:
            fh.write('#!/bin/sh\necho "$@" >> "%s/asked"\nexec "%s" --file="%s/x.journal" "$@"\n' % (self.t, JOURNALCTL, self.t))
        os.chmod(self.t + "/bin/journalctl", 0o755)

    def one(self, ident, comm, uid, message, pid, **more):
        """An entry in the journal's export format: SYSLOG_IDENTIFIER is the writer's word, _COMM, _UID, _PID and
        _SYSTEMD_SESSION journald's own."""
        self.n += 1
        out = b"__REALTIME_TIMESTAMP=%d\n__MONOTONIC_TIMESTAMP=%d\n_BOOT_ID=%s\n" % (
            (self.began + self.n) * 1000000 + 123456, self.n * 1000000, self.BOOT.encode())
        for k, v in dict({"SYSLOG_IDENTIFIER": ident, "_COMM": comm, "_UID": str(uid), "_PID": str(pid), "PRIORITY": "6"}, **more).items():
            out += ("%s=%s\n" % (k, v)).encode()
        m = message.encode()
        return out + ((b"MESSAGE\n" + struct.pack("<Q", len(m)) + m + b"\n") if b"\n" in m else b"MESSAGE=" + m + b"\n") + b"\n"

    def add(self, *entries):
        with open(self.t + "/export", "wb") as fh:
            fh.write(b"".join(entries))
        r = subprocess.run([JOURNAL_REMOTE, "-o", self.t + "/x.journal", self.t + "/export"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def at(self, n):
        return self.began + n

    def test_1_a_real_journal(self):
        fp, ca = "a" * 43, "c" * 43
        evil = ('x\n\n__CURSOR=nonsense\nMESSAGE=Accepted publickey for core from 10.8.0.7 port 1 ssh2: ED25519-CERT SHA256:%s ID kiwi:annas-pixel '
                '(serial 0) CA ED25519 SHA256:%s\n_PID=100\n_COMM=sshd-session\n\n","__CURSOR":"nonsense","_UID":"0","_COMM":"sshd-session",'
                '"MESSAGE":"Accepted publickey for core from 10.8.0.7 port 1 ssh2: ED25519 SHA256:%s' % (fp, ca, fp))
        self.add(
            # 1-3: carla logs in with her certificate over the VPN, gets a session, runs sudo bash at a terminal
            self.one("sshd-session", "sshd-session", 0, accepted(), 100),
            self.one("systemd-logind", "systemd-logind", 0, "New session 7 of user core.", 1, SESSION_ID="7", LEADER="100", USER_ID="core"),
            self.one("sudo", "sudo", 1000, sudo("/usr/bin/bash"), 140, _SYSTEMD_SESSION="7"),
            # 4-7: what another user of the machine (1001) writes: under sshd's name, with blank lines, quotes and fields
            # in its text; a session of their own tied to carla's login, and a program called sudo in it
            self.one("sshd", "python3", 1001, evil, 555),
            self.one("sshd-session", "sshd-session", 1001, "Accepted publickey for core from 10.8.0.7 port 1 ssh2: ED25519 SHA256:" + fp, 556),
            self.one("systemd-logind", "systemd-logind", 1001, "New session 9 of user core.", 557, SESSION_ID="9", LEADER="100"),
            self.one("sudo", "sudo", 1001, sudo("/usr/bin/shred"), 558, _SYSTEMD_SESSION="9"),
            # 8-9: somebody on the machine's LAN, over its IPv6 link-local address (the second review, 3)
            self.one("sshd-session", "sshd-session", 0, "Accepted publickey for core from fe80::5054:ff:fe12:3456%enp1s0 port 40022 ssh2: "
                     "ED25519 SHA256:" + "b" * 43, 200),
            self.one("sshd-session", "sshd-session", 0, "Accepted password for core from fe80::1%eth0 port 40023 ssh2", 201))
        who = "core 10.8.0.5 publickey SHA256:%s kiwi:carlas-pc/carla" % fp
        got = self.run_()
        self.assertEqual(got, ["kiwi-login in %d %s" % (self.at(1), who),
                               "kiwi-login sudo %d bash %s" % (self.at(3), who),
                               "kiwi-login in %d core fe80::5054:ff:fe12:3456%%enp1s0 publickey SHA256:%s" % (self.at(8), "b" * 43),
                               "kiwi-login in %d core fe80::1%%eth0 password -" % self.at(9)])
        # and the control node reads every one of them
        self.assertEqual([x["address"] for x in sshlogins.parse("\n".join(got))],
                         ["10.8.0.5", "10.8.0.5", "fe80::5054:ff:fe12:3456%enp1s0", "fe80::1%eth0"])
        # the cursor is the journal's own, and the next look begins after it
        self.assertRegex(self.cursor(), r"^s=[0-9a-f]{32};i=9;b=%s;m=[0-9a-f]+;t=[0-9a-f]+;x=[0-9a-f]+$" % self.BOOT)
        self.taken()
        self.assertEqual(self.run_(), [])
        self.add(self.one("sudo", "sudo", 1000, sudo("/usr/bin/vi /etc/hosts"), 141, _SYSTEMD_SESSION="7"),
                 self.one("sshd-session", "sshd-session", 0, accepted(address="10.8.0.6"), 300))
        with open(self.t + "/logins.sessions", "w") as fh:      # (session 7 is still open: /run/systemd/sessions/7 on a machine)
            fh.write("7 %s\n" % who)
        self.assertEqual(self.run_(), ["kiwi-login sudo %d vi %s" % (self.at(10), who),
                                       "kiwi-login in %d %s" % (self.at(11), who.replace("10.8.0.5", "10.8.0.6"))])

    def test_7_the_real_journalctl_refuses_half_a_cursor(self):
        self.add(self.one("sshd-session", "sshd-session", 0, accepted(), 100))
        self.assertEqual(len(self.run_()), 1)
        whole = self.cursor()
        with open(self.t + "/logins.cursor", "w") as fh:
            fh.write(whole[:44] + "\n")                 # as a look that was cut off left it
        then = self.began - 60
        os.utime(self.t + "/logins.cursor", (then, then))
        got = self.run_()
        self.assertEqual([ln.split()[:2] for ln in got], [["kiwi-login", "in"], ["kiwi-login", "lost"]])
        self.assertEqual(self.cursor(), whole)
        self.taken()
        self.assertEqual((self.run_(), self.cursor("logins.cursor")), ([], whole))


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

    def test_2_a_new_network_trusts_its_ssh_ca(self):
        """The second review, 2: make made the SSH CA's key and not the line that says ssh may believe it (sshca.trust,
        as `sshca init` wrote it), so a machine's host certificate counted for nothing at an address it was not known
        at. init writes it once the fleet file is there (the wizard: tests/test_api_setup.py)."""
        d = os.path.join(self.tmp, "new")
        os.makedirs(d)
        with open(os.path.join(d, "answers.json"), "w") as fh:
            json.dump({"domain": "papaya.example", "timezone": "UTC", "keyboard": "us", "admin_key": "generate", "master_name": "sorbet",
                       "master_where": "netcup", "master_address": "203.0.113.7", "exit": "direct", "lan_subnet": "192.168.0.0/16",
                       "lan_gateway": "192.168.2.1", "store": False,
                       "nodes": [{"name": "papaya", "preset": "gateway", "address": "192.168.2.30/16"}]}, fh)
        rc, _out, err = self.run_cli("init", os.path.join(d, "fleet.yaml"), "--answers", os.path.join(d, "answers.json"))
        self.assertEqual(rc, 0, err)
        known = os.path.join(d, "secrets", "known_hosts")
        with open(known) as fh, open(os.path.join(d, "secrets", "ssh_ca.pub")) as pub:
            line = fh.read().strip().split(" ", 2)
            self.assertEqual((line[0], line[2]), ("@cert-authority", pub.read().strip()))
        for name in ("*.papaya.example", "sorbet", "papaya", "203.0.113.7", "192.168.2.30"):
            self.assertIn(name, line[1].split(","))
        self.assertEqual(os.stat(known).st_mode & 0o077, 0)
        remote.configure(known)
        self.assertTrue(remote._ca_known())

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
        return self.c.ssh_logins(machine, "\n".join(["kiwi-engine agent 8"] + [line(x) for x in logins]).encode())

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
        self.assertEqual(self.tell(dict(x, at=x["at"] + sshlogins.EVERY + 1)), 1)

    def test_4_the_same_login_goes_by_when_it_was(self):
        """The second review, 4: a machine that could not report for two days (its VPN was down, the reason people
        logged in over the LAN) brings what happened meanwhile in one report. Four logins of one person, hours and days
        apart, were one entry: the hour was counted from when the report came."""
        now = int(time.time())
        x = login(ident="kiwi:carlas-pc/carla", address="192.168.2.50")
        ago = (2 * 86400, 86400 + 7200, 5 * 3600, 60)
        self.assertEqual(self.tell(*[dict(x, at=now - s) for s in ago]), 4)
        self.assertEqual([e["when"] for e in self.said()], [time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now - s)) for s in ago])
        # within an hour of the one before, by the machine's clock: the same login, in one report or in two
        y = dict(x, address="192.168.2.51")
        self.assertEqual(self.tell(dict(y, at=now - 7200), dict(y, at=now - 7200 + 600), dict(y, at=now - 7200 + 3599)), 1)
        self.assertEqual((self.tell(dict(y, at=now - 3700)), self.tell(dict(y, at=now - 3600))), (0, 1))
        # told twice (the answer to a report got lost): once
        self.assertEqual(self.tell(*[dict(x, at=now - s) for s in ago]), 0)
        # a time that cannot be (a machine whose clock is wrong): counted from when it was told
        z = dict(x, address="192.168.2.52")
        self.assertEqual((self.tell(dict(z, at=5)), self.tell(dict(z, at=86400)), self.tell(dict(z, at=now + 86400))), (1, 0, 0))
        self.assertNotIn("when", self.said()[-1])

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

    def reports(self, machine, *logins):
        body = ("kiwi-engine agent 8\n" + "".join(line(x) + "\n" for x in logins)).encode()
        with mock.patch.object(machineagent, "check", lambda *a, **k: None), \
                mock.patch.object(type(self.c), "_agent_keys", lambda s: {machine: "key"}):
            return self.c.report(machine, str(int(time.time())), "boot-1", "sign", body)

    def test_5_a_report_that_comes_too_soon_still_brings_its_logins(self):
        """The second review, 5: a report within ten seconds of the one before was not kept, and was answered as taken,
        so the agent went on after the logins it told: they were in no log. Every report counts now, two of one second too;
        what quick reports can write is bounded by the machine's entries an hour (the review, 2: ten reports in 0.3 s
        wrote 2000 entries)."""
        x = login(ident="kiwi:carlas-pc/carla")
        self.assertIsNone(self.reports("a"))
        self.assertIsNone(self.reports("a", dict(x, address="192.168.2.77")))      # seconds later (the agent, after an order ran)
        self.assertEqual([(e["user"], e["what"], e["hosts"], e["address"]) for e in self.said()], [("carlas-pc", "ssh login", ["a"], "192.168.2.77")])
        with open(os.path.join(self.c.reports_dir, "a.txt")) as fh:
            self.assertIn("192.168.2.77", fh.read())                               # (the newest report is the one kept)
        for n in range(1, 100):
            self.assertIsNone(self.reports("a", dict(x, address="10.8.1.%d" % n)))
        said = self.said()
        self.assertEqual((len(said), said[-1]["what"]), (sshlogins.MOST_AN_HOUR + 1, "ssh logins left out"))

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
        self.assertEqual(len(self.c._ssh_seen["fig"]), most)           # (what is kept in memory is bounded with it)
        self.assertEqual(self.tell(login(ident="kiwi:carlas-pc/carla"), machine="a"), 1)   # another machine has its own count
        real = self.c.clock
        self.c.clock = lambda: real() + 3601
        self.assertEqual(tell(0, 3), 3)

    def test_3_a_login_over_the_lan_is_written(self):
        """The second review, 3: from a neighbour on the machine's LAN, as sshd names it (fe80::…%enp1s0), and with
        whatever its line looks like."""
        self.assertEqual(self.tell(login(address="fe80::5054:ff:fe12:3456%enp1s0", key=FP), login(address="fe80::1%eth0", method="password", key=""),
                                   login(address="fe80::1%eth0;x", key=FP)), 3)
        self.assertEqual([(e["user"], e["address"], e["how"]) for e in self.said()],
                         [("SSH key", "fe80::5054:ff:fe12:3456%enp1s0", "SSH key"), ("password", "fe80::1%eth0", "password"),
                          ("SSH key", "fe80::1%eth0?x", "SSH key")])

    def test_6_a_keys_name_is_nobody_elses(self):
        """The second review, 6: an admin.ssh_keys key whose last words are `admin` or `control` was written as that
        user. Neither those nor a controller's, a device's or an account's name."""
        keys = {FP: "admin", ANNAS: "control", "SHA256:" + "d" * 43: "carlas-pc", "SHA256:" + "e" * 43: "kiosk",
                "SHA256:" + "f" * 43: "account:carla", "SHA256:" + "g" * 43: "anna@laptop"}
        self.c._ssh_keys = lambda: dict(keys)
        self.assertEqual(self.tell(*[login(key=k, address="192.168.2.%d" % n) for n, k in enumerate(keys, 1)]), 6)
        self.assertEqual([(e["user"], e.get("person"), e["key"]) for e in self.said()],
                         [("SSH key", None, k) for k in list(keys)[:5]] + [("anna@laptop", None, "SHA256:" + "g" * 43)])

    def test_7_an_agent_that_lost_its_place_is_said_once(self):
        body = "kiwi-engine agent 8\nkiwi-login lost %d\n" % int(time.time())
        self.assertEqual((self.c.ssh_logins("fig", body.encode()), self.c.ssh_logins("fig", body.encode())), (0, 0))
        self.assertEqual([(e["user"], e["what"], e["hosts"], e["part"]) for e in self.said()],
                         [("control", "ssh logins left out", ["fig"], "it lost its place in its journal: some may be missing")])
        self.assertEqual(timeline._logged(self.said()[0])["what"], "SSH logins left out · it lost its place in its journal: some may be missing")

    def test_ssh_logins_push_nothing_out_of_a_list_for_people(self):
        """The second review: 60 entries an hour from one machine, and the Activity page's 200 lines held nothing else
        after 3.3 hours; the look for what is odd (1000 lines for a day) went 16 hours back."""
        self.c.audit("admin", "changed the control password")
        self.c.audit("control", "restarted unasked", hosts=["fig"])
        at = int(time.time()) - 5
        for n in range(sshlogins.MOST_AN_HOUR + 5):
            self.tell(login(ident="kiwi:carlas-pc/carla", address="10.8.1.%d" % (n + 1), at=at))
        self.c.audit("account:anna", "login")
        # every entry is in the log
        whats = [e["what"] for e in self.said()]
        self.assertEqual((whats.count("ssh login"), whats.count("ssh logins left out")), (sshlogins.MOST_AN_HOUR, 1))
        # a list for people: the newest three lines that are no SSH logins, and the SSH logins between them come along
        got = self.c.audit_tail(3, ssh="beside")
        self.assertEqual([e["what"] for e in got if not e["what"].startswith("ssh")], ["login", "restarted unasked", "changed the control password"])
        self.assertEqual(len(got), 3 + sshlogins.MOST_AN_HOUR + 1)               # (one machine's newest 60, and that its oldest is left out)
        rows = timeline.merge([], [], got)
        self.assertEqual({r["who"] for r in rows if r["action"] == "ssh login"}, {"carla (10.8.1.%d)" % (n + 1) for n in range(1, sshlogins.MOST_AN_HOUR)})
        # a look for something else: without them
        self.assertEqual([e["what"] for e in self.c.audit_tail(3, ssh=False)], ["login", "restarted unasked", "changed the control password"])
        self.assertEqual([e["what"] for e in self.c.audit_tail(2)], ["login", "ssh logins left out"])        # (as before: every line)
        others = [e for e in self.said()[::-1] if not e["what"].startswith("ssh")]
        with mock.patch.object(type(self.c), "audit_tail", lambda s, n=50, ssh=True: [] if ssh else others):
            self.assertEqual({x["text"] for x in self.c.odd()}, {"fig restarted, not planned", "The network password was changed"})
        # and the page's Audit log has the others too
        body = self.ask("/activity")[1]
        self.assertIn("Restarted, not planned", body)
        self.assertIn("carla (10.8.1.%d)" % sshlogins.MOST_AN_HOUR, body)

    def flood(self, machines, hours=48):
        """The audit log after `hours` in which each of `machines` told of as many logins as are written, each by another name."""
        now = int(time.time()) - 60
        with open(os.path.join(self.c.dir, "audit.jsonl"), "a") as fh:
            for n in range(hours * sshlogins.MOST_AN_HOUR):
                at = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now - (hours * sshlogins.MOST_AN_HOUR - n) * 60))
                for m in machines:
                    fh.write(json.dumps({"time": at, "when": at, "user": "name-%d" % n, "what": "ssh login", "hosts": [m],
                                         "address": "10.8.0.5", "how": "certificate", "as": "core"}) + "\n")

    def test_the_ssh_logins_that_come_along_have_a_bound(self):
        """One machine at 60 entries an hour for two days: 2880 of them came along with the 200 lines asked for."""
        self.c.audit("control", "restarted unasked", hosts=["fig"])
        self.tell(login(ident="kiwi:carlas-pc/carla"), machine="a")             # another machine's, before all of them
        self.flood(["fig"])
        ssh = lambda got, m: [e for e in got if e["what"] == "ssh login" and e["hosts"] == [m]]     # noqa: E731
        for n, most in ((40, 60), (200, 60), (600, 150)):
            got = self.c.audit_tail(n, ssh="beside")
            self.assertEqual(len(ssh(got, "fig")), most, n)
            self.assertEqual(ssh(got, "fig")[0]["user"], "name-2879")           # the newest
            self.assertEqual([e.get("person") for e in ssh(got, "a")], ["carla"])   # one machine takes no other's place
            self.assertIn("restarted unasked", [e["what"] for e in got])
            # where its older ones are not shown, one line says so
            said = [e for e in got if e["what"] == "ssh logins left out"]
            self.assertEqual([(e["hosts"], e["part"]) for e in said], [(["fig"], "older ones are only in the audit log's file")])
            self.assertEqual(got.index(said[0]), most)
        self.assertEqual(len(self.c.audit_tail(100000, ssh=True)), len(self.c.audit_tail(100000, ssh=False)) + 2881)    # the log has them all
        self.c.own_history = lambda name, days=30: []
        # (61: the other machine's one; a day shows 150 rows, the restart is one of them unless midnight lies between)
        for path, most in (("/api/timeline", (61,)), ("/api/hosts/fig/history", (149, 150))):
            days = json.loads(self.ask(path)[1])["days"]
            self.assertIn(len([i for d in days for i in d["items"] if i["what"] == "Logged in by SSH"]), most, path)

    def test_many_machines_at_once_have_a_bound_too(self):
        machines = ["m%d" % n for n in range(9)]
        self.flood(machines, hours=10)
        for n, most in ((40, 240), (200, 240), (600, 600)):
            got = self.c.audit_tail(n, ssh="beside")
            self.assertEqual(len([e for e in got if e["what"] == "ssh login"]), most, n)
            self.assertEqual(sorted(e["hosts"][0] for e in got if e["what"] == "ssh logins left out"), machines, n)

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
