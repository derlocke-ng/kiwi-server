"""The short front of the command line (front.py): the new names are the old commands with the same argv, the
short help names exactly the everyday commands, the default network is never a guess between two, and every
spelling the app, the control node and the drills use goes through untouched."""
import contextlib
import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import own_network

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import cli, front  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402

F = "/home/anna/kiwi/fleet.yaml"        # a network named on the command line: a path, not on this computer
TAR = "SHA256:" + "A" * 43

# argv as Kiwi Server (gui/kiwi-server-gui), the control node (control.py) and the drills (tests/drills) pass them
OLD_SPELLINGS = [
    # control.py
    ["compliance", F, "--checks"],
    ["compliance", F, "--lang", "de", "--zip", "-"],
    ["control", "ring", F],
    ["history", F, "papaya", "--days", "30", "--porcelain"],
    ["apply", F, "--update", "--careful", "--reboot", "papaya", "fig"],
    ["apply", F, "--update", "damson"],
    ["vps", "restart", F, "sorbet"],
    ["vps", "revert", F, "sorbet", "--name", "kiwi-20261201-1000", "--yes"],
    ["unlock", F, "papaya", "--accept-boot-key", TAR],
    ["unlock", F, "--boot-keys"],
    ["unlock", F, "--data"],
    ["unlock", F, "papaya", "--addresses", "--porcelain"],
    ["unlock", F, "papaya", "--tunnel", "--porcelain"],
    ["unlock", F, "papaya", "--allow-address", "198.51.33.20"],
    ["backup", F],
    ["accounts", F, "erase", "anna", "--yes", "--only", "nextcloud@papaya"],
    ["accounts", F, "export", "anna", "--password-stdin", "--out", "/state/control/exports/anna.zip"],
    ["service", F, "papaya", "kn-nginx", "restart"],
    ["doctor"],
    ["notify", F, "--test"],
    ["backups", F, "papaya", "--now"],
    ["backups", F, "papaya", "--new"],
    ["backups", F, "papaya", "nextcloud", "--restore", "--at", "2026-12-01 10:00"],
    ["prune", F, "papaya"],
    ["move", F, "vault", "papaya", "fig", "--yes", "--gone"],
    ["switch", F, "vault", "papaya", "--yes"],
    ["rotate", F, "ring", "papaya"],
    ["rotate", F, "ca", "--finish", "--tell"],
    ["rotate", F, "wireguard", "sorbet", "--switch"],
    ["rotate", F, "ssh"],
    ["adopt", F, "fig", "--as", "odroid@192.168.2.40", "--password-stdin", "--new-host-key"],
    ["openwrt", F, "--wireguard", "secrets/devices/router.conf", "--apply", "root@192.168.1.1", "--password-stdin"],
    ["apply", F, "papaya", "--ssh", "core@192.168.2.30"],
    ["next", F, "papaya", "--yes", "--set-up", "--at", "192.168.2.30"],
    ["next", F, "papaya", "--yes"],
    ["remove", F, "papaya", "--yes"],
    ["power", F, "papaya", "restart", "--yes"],
    ["power", F, "papaya", "off", "--yes"],
    ["power", F, "papaya", "quince", "restart", "--yes"],
    ["firmware", F, "papaya", "--yes", "--only", "tok1"],
    ["netboot", F, "papaya", "--queue", "/state/netboot", "--book", "/state/book"],
    ["wake", F, "papaya"],
    ["mtu", F, "papaya", "--write"],
    ["client", "iso", F, "anna-pc", "--output", "/state/anna-pc.iso", "--join-stdin"],
    ["federate", F, "--invite", "/state/link.json"],
    ["federate", F, "--accept", "/state/link.json"],
    ["access", F, "--porcelain"],
    # Kiwi Server
    ["sshca", F],
    ["secrets", "init", F],
    ["secrets", "move-pq", F],
    ["secrets", "forget", F, "papaya", "dns.pihole_password"],
    ["secrets", "autolock", "-", "--idle", "15m"],
    ["control", "run", F, "apply"],
    ["control", "run", F, "update"],
    ["control", "push", F],
    ["control", "orders", F, "papaya"],
    ["control", "order", F, "papaya", "restart", "kn-nginx"],
    ["control", "ack", F, "key1"],
    ["status", F, "papaya"],
    ["list", F, "--porcelain"],
    ["sources", F],
    ["service", F, "papaya", "kn-nginx", "logs"],
    ["rotate", F],
    ["render", F],
    ["build", F],
    ["plan", F, "papaya"],
    ["move", F, "vault", "papaya", "fig"],
    ["federate", F, "/home/anna/kiwi-2/fleet.yaml"],
    ["enroll", F, "phone"],
    ["connect", F],
    ["client", "remove", F, "anna-pc"],
    ["accounts", F, "where", "anna"],
    ["toolchain", "build"],
    ["names"],
    ["names", F],
    # the drills and the tests
    ["status", "/fleet/fleet.yaml", "papaya", "--porcelain"],
    ["watch", F, "papaya", "--once"],
    ["control", "activity", F, "--porcelain"],
    ["control", "pull", F],
    ["standby", F, "--porcelain"],
    ["onion", F, "git.papaya", "--show", "anna"],
    ["enroll", F, "drill-fed-group", "--group", "devices", "--existing"],
    ["backups", F, "store", "--from-offsite", "papaya"],
    ["add", F, "master", "--address", "203.0.113.10"],
    ["add", F, "node", "--target", "debian"],
    ["client", "add", F, "office-pc", "--managed"],
    ["init", "/tmp/x/fleet.yaml", "--answers", "/tmp/x/answers.json"],
    ["render", F, "sorbet", "--no-backup", "-o", "/tmp/x/out"],
    ["validate", F, "--porcelain"],
    ["netboot", F, "papaya", "--out", "/tmp/x/papaya.tar"],
    ["netboot", "fleet.yaml", "a", "--hours", "12"],
    ["signup", "serve", "--state", "/state"],
    ["ssh-config", F, "--write"],
    ["status", "fleet.yaml"],
    ["move", "fleet.yaml", "--mesh", "10.42.0.0/16", "--domain", "internal", "--porcelain"],
    ["build", "--starter", "--output", "/tmp/x/kiwi-starter.iso"],
    ["sources", "new", "/tmp/x/mods"],
    ["device", "qr", "/tmp/x/phone.conf", "--png"],
    ["control", "join", F, "https://control.papaya.home/join#abc"],
    ["restore", "--ssh", "admin@192.168.2.30", "--into", "/tmp/x"],
    ["help"],
    ["version"],
]


PARSER = cli.build_parser()


def parse(argv):
    return vars(PARSER.parse_args(argv))


class Home(unittest.TestCase):
    """A throwaway home and working folder: nothing of this computer's networks is read."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        own_network(self)
        self.home = os.path.join(self.tmp, "home")
        self.conf = os.path.join(self.home, ".config")
        os.makedirs(self.conf)
        env = mock.patch.dict(os.environ, {"HOME": self.home, "XDG_CONFIG_HOME": self.conf})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("KIWI_FLEET", None)
        cwd = os.getcwd()
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        os.chdir(work)
        self.addCleanup(os.chdir, cwd)
        self.parser = cli.build_parser()

    def network(self, folder="kiwi"):
        path = os.path.join(self.home, folder, "fleet.yaml")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write("hosts: {}\n")
        return path

    def rewrite(self, *words):
        return front.rewrite(list(words), self.parser)

    def main(self, *words):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(list(words))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()


class TestNewSpellings(Home):
    def pairs(self, net):
        return [
            ("machine list", ["list", net]),
            ("machine list --porcelain", ["list", net, "--porcelain"]),
            ("machine show papaya", ["show", net, "papaya"]),
            ("machine add node", ["add", net, "node"]),
            ("machine add /srv/b/fleet.yaml master fig --address 1.2.3.4",
             ["add", "/srv/b/fleet.yaml", "master", "fig", "--address", "1.2.3.4"]),
            ("machine adopt fig --as odroid@192.168.2.40", ["adopt", net, "fig", "--as", "odroid@192.168.2.40"]),
            ("machine remove %s papaya --yes" % net, ["remove", net, "papaya", "--yes"]),     # --yes: named
            ("machine restart %s papaya --yes" % net, ["power", net, "papaya", "restart", "--yes"]),
            ("machine restart /srv/b/fleet.yaml papaya", ["power", "/srv/b/fleet.yaml", "papaya", "restart"]),
            ("machine restart papaya quince", ["power", net, "papaya", "quince", "restart"]),        # one after the other
            ("machine restart %s papaya --yes quince" % net, ["power", net, "papaya", "quince", "restart", "--yes"]),   # (an option anywhere)
            ("machine restart --yes %s papaya quince" % net, ["power", net, "papaya", "quince", "restart", "--yes"]),
            ("power %s papaya quince --yes restart" % net, ["power", net, "papaya", "quince", "restart", "--yes"]),
            ("machine off papaya", ["power", net, "papaya", "off"]),
            ("machine wake papaya", ["wake", net, "papaya"]),
            ("machine history papaya --days 7", ["history", net, "papaya", "--days", "7"]),
            ("data backup papaya", ["backups", net, "papaya", "--now"]),
            ("data snapshots papaya nextcloud", ["backups", net, "papaya", "nextcloud"]),
            ("data restore papaya nextcloud --time '2026-12-01 10:00'",
             ["backups", net, "papaya", "nextcloud", "--time", "2026-12-01 10:00", "--restore"]),
            ("data prune papaya --dry-run", ["prune", net, "papaya", "--dry-run"]),
            ("network backup --local /tmp/x", ["backup", net, "--local", "/tmp/x"]),
            ("network restore --ssh admin@192.168.2.30 --into /tmp/y",
             ["restore", "--ssh", "admin@192.168.2.30", "--into", "/tmp/y"]),
            ("network recovery", ["recovery", net]),
            ("network renumber --vpn-subnet 10.42.0.0/16 --domain internal",
             ["renumber", net, "--vpn-subnet", "10.42.0.0/16", "--domain", "internal"]),
            ("app move %s nextcloud papaya fig --yes" % net, ["move", net, "nextcloud", "papaya", "fig", "--yes"]),
            ("app move nextcloud papaya fig", ["move", net, "nextcloud", "papaya", "fig"]),     # (the preview)
            ("app switchover %s vault --yes" % net, ["switchover", net, "vault", "--yes"]),
            ("app warm-standby", ["warm-standby", net]),
            ("app list papaya", ["parts", net, "papaya"]),
            ("disk list papaya", ["disks", net, "papaya"]),
            ("disk unlock papaya --manual", ["unlock", net, "papaya", "--manual"]),
            ("device add --this-computer", ["connect", net]),
            ("device add laptop --this-computer --group family",
             ["connect", net, "--group", "family", "--name", "laptop"]),
            ("device remove --this-computer", ["connect", net, "--remove"]),
        ]

    def test_each_new_name_is_the_old_command_with_the_same_argv(self):
        net = self.network()
        yes = mock.patch.object(front, "ask", lambda question: True)        # (a person says yes where it asks)
        yes.start()
        self.addCleanup(yes.stop)
        for new, old in self.pairs(net):
            with self.subTest(new):
                got = self.rewrite(*shlex.split(new))
                self.assertEqual(got, old)
                a, b = parse(got), parse(old)
                self.assertIs(a["fn"], b["fn"])
                self.assertEqual(a, b)

    def test_every_noun_word_has_an_old_command_that_exists(self):
        subs = front._subs(self.parser)
        for noun, rows in front.NOUNS.items():
            for verb, _args, _what, old in rows:
                if (noun, verb) in front.OLD:
                    self.assertIn(front.OLD[noun, verb][0], subs, (noun, verb))
                    self.assertTrue(old, (noun, verb))
                else:
                    self.assertEqual((noun, verb, old), (noun, verb, ""))
                    self.assertIn(verb, next(a for a in subs["network"]._actions if a.dest == "action").choices)
        self.assertEqual(set(front.NOUNS) & set(subs), {"network"})     # a noun is no old command (network: use, list)

    def test_a_noun_alone_lists_its_words(self):
        rc, out, err = self.main("data")
        self.assertEqual((rc, err), (0, ""))
        self.assertIn("kiwi-server data backup <machine> [app...]", out)
        self.assertIn("(backups --restore)", out)
        self.assertEqual(self.main("help", "machine")[1], self.main("machine", "--help")[1])

    def test_a_wrong_word_says_which_there_are(self):
        rc, out, err = self.main("machine", "reboot", "papaya")
        self.assertEqual(rc, 2)
        self.assertIn("machine has no 'reboot': machine list|show|add|adopt|remove|restart|off|wake|history", err)
        rc, out, err = self.main("machin")
        self.assertIn("did you mean machine?", err)

    def test_a_machine_left_out_is_asked_for(self):
        self.network()
        with self.assertRaisesRegex(KiwiError, "which machine"):
            self.rewrite("machine", "restart")

    def test_help_of_a_new_name_is_the_old_commands(self):
        self.assertEqual(self.rewrite("machine", "wake", "--help"), ["wake", "--help"])
        self.assertEqual(self.rewrite("data", "restore", "papaya", "--help"), ["backups", "--help"])
        self.assertEqual(self.rewrite("help", "update"), ["update", "--help"])
        self.assertEqual(self.rewrite("help", "status"), ["status", "--help"])     # no network wanted for a help


class TestShortHelp(Home):
    EVERYDAY = ["init", "next", "status", "update", "preview", "machine", "device", "connect", "logins", "data", "unlock"]

    def test_kiwi_server_alone_lists_the_eleven_everyday_commands(self):
        rc, out, err = self.main()
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(out, front.short_help() + "\n")
        lines = out.splitlines()
        commands = [ln.split()[1] for ln in lines if ln.startswith("  kiwi-server ")]
        self.assertEqual(commands, self.EVERYDAY)
        self.assertEqual(len(lines), 2 + 11 + 2)                                # title, blank, 11, blank, one line
        self.assertEqual(lines[-1], "All of them, and how the network is chosen: kiwi-server help all")
        self.assertTrue(all(len(ln) <= 100 for ln in lines))

    def test_every_everyday_command_is_one_that_runs(self):
        net = self.network()
        yes = mock.patch.object(front, "ask", lambda question: True)        # (update asks: a person says yes)
        yes.start()
        self.addCleanup(yes.stop)
        for usage, _what in front.EVERYDAY:
            words = [w.split("|")[0] for w in usage.split() if not w.startswith(("[", "<")) and w != "..."]
            with self.subTest(usage):
                got = self.rewrite(*words + (["papaya"] if "<" in usage else []))
                self.assertIn(got[0], front._subs(self.parser))
                if got[0] != "init":
                    self.assertIn(net, got)
                parse(got)

    def test_help_all_has_every_old_line_and_the_new_names(self):
        rc, out, _err = self.main("help", "all")
        self.assertEqual((rc, out), (0, cli.USAGE + "\n"))
        self.assertEqual(self.main("help")[1], out)                             # as before
        self.assertEqual(self.main("--help")[1], out)
        for noun in list(front.NOUNS) + ["update"]:
            self.assertIn("\n  kiwi-server %s " % noun, out)
        self.assertIn(front.NETWORK_RULE, out)


class TestDefaultNetwork(Home):
    def test_the_one_network_this_computer_knows_is_taken(self):
        net = self.network()
        yes = mock.patch.object(front, "ask", lambda question: True)        # (what does not only read asks: yes)
        yes.start()
        self.addCleanup(yes.stop)
        self.assertEqual(self.rewrite("status"), ["status", net])
        self.assertEqual(self.rewrite("status", "papaya", "--porcelain"), ["status", net, "papaya", "--porcelain"])
        self.assertEqual(self.rewrite("secrets", "open"), ["secrets", "open", net])
        self.assertEqual(self.rewrite("secrets", "show", "papaya"), ["secrets", "show", net, "papaya"])
        self.assertEqual(self.rewrite("control", "run", "apply", "papaya"), ["control", "run", net, "apply", "papaya"])
        self.assertEqual(self.rewrite("ai", "models", "lemon"), ["ai", "models", net, "lemon"])
        self.assertEqual(self.rewrite("device", "add", "phone"), ["device", "add", net, "phone"])
        self.assertEqual(self.rewrite("access", "family", "nodes"), ["access", net, "family", "nodes"])
        self.assertEqual(self.rewrite("sources", "add", "https://example.org/m.git"),
                         ["sources", net, "add", "https://example.org/m.git"])
        self.assertEqual(self.rewrite("apply", "--ssh", "core@10.0.0.2", "papaya"),
                         ["apply", net, "--ssh", "core@10.0.0.2", "papaya"])
        self.assertEqual(self.rewrite("build", "papaya"), ["build", net, "papaya"])

    def test_two_networks_and_none_named_asks_which(self):
        self.network("kiwi")
        self.network("kiwi-2")
        with self.assertRaises(KiwiError) as e:
            self.rewrite("status")
        said = str(e.exception)
        self.assertTrue(said.startswith("which network? This computer knows 2: "), said)
        self.assertIn("kiwi/fleet.yaml", said)
        self.assertIn("kiwi-2/fleet.yaml", said)
        self.assertIn("kiwi-server network use <fleet file>", said)
        rc, out, err = self.main("status")
        self.assertEqual((rc, out), (2, ""))
        self.assertTrue(err.startswith("error: which network?"), err)

    def test_kiwi_servers_recent_networks_count(self):
        self.network("kiwi")
        other = os.path.join(self.tmp, "elsewhere", "fleet.yaml")
        os.makedirs(os.path.dirname(other))
        open(other, "w").close()
        os.makedirs(os.path.join(self.conf, "kiwi-server"))
        with open(os.path.join(self.conf, "kiwi-server", "gui.json"), "w") as f:
            json.dump({"recent": [os.path.join(self.home, "kiwi", "fleet.yaml"), other, "/gone/fleet.yaml"]}, f)
        self.assertEqual(len(front.known_networks()), 2)                        # the same one once, a gone one not
        with self.assertRaisesRegex(KiwiError, "knows 2"):
            self.rewrite("logins")

    def test_the_networks_by_name(self):
        """Kiwi Server's menu at the top: the Network name, without one the domain, else the folder (455)."""
        def made(folder, text, **files):
            path = os.path.join(self.home, folder, "fleet.yaml")
            os.makedirs(os.path.join(os.path.dirname(path), "secrets") if files.get("open") else os.path.dirname(path))
            with open(path, "w", encoding="utf-8") as f:
                f.write(text)
            if files.get("store"):
                open(os.path.join(os.path.dirname(path), "secrets.age"), "w").close()
            return path
        made("kiwi", "defaults: {network_label: Kanzlei Berg, domain: berg.internal}\n", store=True, open=True)
        made("kiwi-2", "defaults: {domain: home}\n", store=True)
        made("kiwi-3", "defaults: {network_label: 7, domain: [a, b]}\n")
        made("kiwi-4", "hosts: [\n")
        made("kiwi-5", "- a list\n", store=True)
        twin = made("kiwi-6", "defaults: {network_label: Kanzlei Berg, domain: two.internal}\n")
        got = front.named(front.known_networks())
        self.assertEqual([(r["name"], r["line"]) for r in got], [
            ("7", ""), ("home", "Store closed"), ("Kanzlei Berg", "~/kiwi-6/fleet.yaml · two.internal"),
            ("Kanzlei Berg", "~/kiwi/fleet.yaml · berg.internal · Store open"), ("kiwi-4", ""), ("kiwi-5", "Store closed")])
        self.assertEqual(got[2]["path"], twin)
        self.assertEqual(front.named([os.path.join(self.home, "gone", "fleet.yaml")])[0]["name"], "gone")
        self.assertEqual(front.named([]), [])

    def test_none_known_says_how_to_name_or_make_one(self):
        rc, out, err = self.main("status")
        self.assertEqual(rc, 2)
        self.assertEqual(err, "error: which network? Name its fleet file (kiwi-server status <fleet file>), "
                              "or make one: kiwi-server init\n")
        self.assertEqual(self.rewrite("build"), ["build"])          # it says itself: a fleet file, or --starter
        self.assertEqual(self.rewrite("sources"), ["sources"])
        self.network("kiwi")
        self.network("kiwi-2")
        with self.assertRaisesRegex(KiwiError, "knows 2"):
            self.rewrite("build")

    def test_a_network_named_wins(self):
        self.network("kiwi")
        two = self.network("kiwi-2")
        os.environ["KIWI_FLEET"] = two
        for argv in (["status", F], ["status", "fleet.yaml", "papaya"], ["status", "~/kiwi/fleet.yaml"],
                     ["secrets", "open", F], ["control", "push", F]):
            self.assertEqual(self.rewrite(*argv), argv)
        open("papaya", "w").close()                     # a file of that name here: taken for the network, as before
        self.assertEqual(self.rewrite("status", "papaya"), ["status", "papaya"])

    def test_kiwi_fleet_then_the_setting_then_the_only_one(self):
        one, two, three = self.network("kiwi"), self.network("kiwi-2"), self.network("kiwi-3")
        rc, out, err = self.main("network", "use", os.path.dirname(two))         # a folder takes its fleet.yaml
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(self.rewrite("status"), ["status", two])
        os.environ["KIWI_FLEET"] = three
        self.assertEqual(self.rewrite("status"), ["status", three])
        del os.environ["KIWI_FLEET"]
        rc, out, _err = self.main("network", "list", "--porcelain")
        got = json.loads(out)
        self.assertEqual((got["default"], got["why"]), (two, "network use"))
        self.assertEqual(sorted(got["networks"]), sorted([one, two, three]))
        os.remove(two)
        with self.assertRaisesRegex(KiwiError, "The default, .*kiwi-2/fleet.yaml .* is not there"):
            self.rewrite("status")                                              # never another one instead

    def test_network_labels(self):
        one, two, broken = self.network(), self.network("kiwi2"), self.network("kiwi3")
        with open(two, "w") as f:
            f.write('defaults: {domain: home, network_label: "  Berg 家 🥝  "}\nhosts: {a: {}}\n')
        with open(broken, "w") as f:
            f.write("defaults: [")
        self.assertEqual(self.main("network", "use", two)[0], 0)
        rc, out, err = self.main("network", "list")
        self.assertEqual(rc, 0, err)
        self.assertIn("* ~/kiwi2/fleet.yaml   Berg 家 🥝   (the default: network use)", out)
        self.assertIn("  ~/kiwi/fleet.yaml\n", out)
        self.assertIn("  ~/kiwi3/fleet.yaml\n", out)
        got = json.loads(self.main("network", "list", "--porcelain")[1])
        self.assertEqual(got["networks"], [one, two, broken])
        self.assertEqual(got["labels"], {two: "Berg 家 🥝"})

    def test_network_use_wants_a_fleet_file(self):
        rc, _out, err = self.main("network", "use", os.path.join(self.tmp, "nothing"))
        self.assertEqual(rc, 1)
        self.assertIn("no fleet file at", err)
        self.assertFalse(os.path.exists(os.path.join(self.conf, "kiwi-server", "cli.json")))


class TestTheDefaultIsNeverSilent(Home):
    """The review of #746: a default network put in is said; what changes things for good asks with its path and takes
    no --yes; the working folder's own network is never passed by; a network named changes nothing of the old way."""

    def said(self, *words, answer=None):
        """(the argv, what stderr got); `answer`: what a person at a terminal types (None: nobody is at one)."""
        err = io.StringIO()
        tty = mock.MagicMock()
        tty.isatty.return_value = answer is not None
        tty.readline.return_value = (answer or "") + "\n"
        with contextlib.redirect_stderr(err), mock.patch.object(front.sys, "stdin", tty):
            try:
                got = self.rewrite(*words)
            except KiwiError as e:
                got = e
        return got, err.getvalue()

    def test_the_network_put_in_is_said_first(self):
        net = self.network()
        got, err = self.said("status", "papaya")
        self.assertEqual(got, ["status", net, "papaya"])
        self.assertEqual(err, "network: ~/kiwi/fleet.yaml (the only one here)\n")
        self.assertEqual(self.said("status", net, "papaya")[1], "")                 # named: nothing said
        os.environ["KIWI_FLEET"] = net
        self.assertEqual(self.said("status")[1], "network: ~/kiwi/fleet.yaml (KIWI_FLEET)\n")

    def test_yes_with_a_default_network_is_refused(self):
        net = self.network()
        for words in (["remove", "papaya", "--yes"], ["machine", "remove", "papaya", "--yes"],
                      ["machine", "restart", "papaya", "--yes"], ["power", "papaya", "off", "--yes"],
                      ["vps", "install", "sorbet", "--yes"], ["app", "move", "vault", "papaya", "fig", "--yes"],
                      ["switchover", "vault", "--yes"], ["netboot", "papaya", "--yes"], ["firmware", "papaya", "--yes"],
                      ["accounts", "erase", "anna", "--yes"], ["next", "papaya", "--yes"]):
            with self.subTest(words):
                got, err = self.said(*words, answer="y")
                self.assertIsInstance(got, KiwiError)
                self.assertTrue(str(got).startswith("name the network to use --yes"), got)
                self.assertTrue(err.startswith("network: ~/kiwi/fleet.yaml"), err)
        for words in (["remove", net, "papaya", "--yes"], ["power", net, "papaya", "off", "--yes"],
                      ["vps", "install", net, "sorbet", "--yes"]):
            self.assertEqual(self.said(*words), (words, ""))                     # named: as before, byte for byte

    def test_the_screen_lock_and_idle_time_are_this_computers(self):
        for action in ("autolock", "screen-watch"):
            words = ["secrets", action]
            got, err = self.said(*words, answer="n")
            self.assertIsInstance(got, KiwiError)
            self.assertEqual(err, "kiwi-server secrets %s acts on this computer. Go on? [y/N] " % action)
            self.assertEqual(self.said(*words, answer="y")[0], words + ["-"])
            self.assertEqual(self.said(*words, "-"), (words + ["-"], ""))
        self.network()
        got, err = self.said("secrets", "autolock", "--idle", "15m", answer="y")
        self.assertEqual(err, "kiwi-server secrets autolock acts on this computer. Go on? [y/N] ")
        self.assertEqual(got, ["secrets", "autolock", "-", "--idle", "15m"])

    def test_what_acts_without_yes_asks_with_the_networks_path(self):
        net = self.network()
        for words in (["remove", "papaya"], ["data", "restore", "papaya", "nextcloud"], ["update"], ["rotate", "ssh"],
                      ["secrets", "forget", "papaya", "pihole_password"], ["prune"], ["wake", "papaya"],
                      ["vps", "revert", "sorbet", "--name", "x"], ["next", "sorbet", "--install-again"], ["control", "run", "remove", "papaya"]):
            with self.subTest(words):
                got, err = self.said(*words)                                    # nobody at a terminal
                self.assertIsInstance(got, KiwiError)
                self.assertIn("wants a yes at a terminal, or the network named", str(got))
                got, err = self.said(*words, answer="n")
                self.assertIn("not done", str(got))
                self.assertIn("acts on the network ~/kiwi/fleet.yaml (the only one here). Go on? [y/N]", err)
                got, err = self.said(*words, answer="y")
                self.assertIn(net, got)
        for words in (["status"], ["prune", "--dry-run"], ["rotate"], ["move", "vault", "papaya", "fig"],
                      ["power", "papaya", "off"], ["data", "snapshots", "papaya"]):       # only reads: not asked
            self.assertIn(net, self.said(*words)[0])
        for words in (["data", "backup", "papaya"], ["apply", "papaya", "--reboot"], ["device", "remove", "phone"],
                      ["enroll", "phone", "--remove"], ["desktop", "remove", "bob"], ["adopt", "fig", "--as", "a@b"],
                      ["control", "push", "--force"], ["control", "order", "papaya", "update"], ["onion", "--new-address"],
                      ["ring", "papaya", "off"], ["unlock", "papaya", "--accept-boot-key", "SHA256:x"],
                      ["unlock", "papaya", "--allow-address", "198.51.33.20"],
                      ["container", "papaya", "kn-nginx", "stop"], ["openwrt", "--apply", "root@r"], ["runbook"],
                      ["secrets", "password", "--off"], ["vps", "snapshots", "sorbet", "--delete", "x"]):
            with self.subTest(words):                                           # the recheck's list: asked
                self.assertIn("wants a yes at a terminal", str(self.said(*words)[0]))

    # what `unlock` takes that only says what to ask and how; every other option of it is asked about (backlog 578: a list of
    # those that change something lacked --pause, --at-boot and --all, and they changed the default network unasked)
    UNLOCK_ONLY_READS = {"--addresses", "--tunnel", "--through", "--address", "--port", "--timeout", "--no-tunnel", "--porcelain", "--quiet",
                         "--verbose", "--output-dir", "--cache", "--toolchain", "--image"}

    def test_every_option_of_unlock_that_changes_something_asks(self):
        net = self.network()
        sub, asked = front._subs(self.parser)["unlock"], set()
        for a in sub._actions:
            opt = next((o for o in a.option_strings if o.startswith("--")), "")
            if opt in ("", "--help"):
                continue
            value = [] if a.nargs in (0, "?") else [str(list(a.choices)[0]) if a.choices else "5"]
            for words in (["unlock", opt] + value, ["unlock", opt + "=" + value[0]] if value else ["unlock", opt],
                          ["unlock", "--addresses", opt] + value, ["unlock", "papaya", "--tunnel", opt] + value):
                with self.subTest(words):
                    got, err = self.said(*words)
                    if opt in self.UNLOCK_ONLY_READS:
                        self.assertIn(net, got)
                        continue
                    asked.add(opt)
                    self.assertIn("wants a yes at a terminal", str(got))
                    got, err = self.said(*words, answer="y")
                    self.assertIn("acts on the network ~/kiwi/fleet.yaml (the only one here). Go on? [y/N]", err)
                    self.assertIn(net, got)
        self.assertTrue({"--pause", "--at-boot", "--all", "--settle", "--tang", "--self", "--accept-boot-key"} <= asked, asked)
        for words in (["disk", "unlock", "--pause", "on"], ["unlock", "--pau", "on"], ["unlock", "papaya"]):
            self.assertIn("wants a yes at a terminal", str(self.said(*words)[0]), words)

    def test_other_changes_that_ran_unasked(self):
        """Found beside unlock's: a machine's backup server, whose controller one is, admin here."""
        net = self.network()
        for words in (["backups", "papaya", "--to", "fig"], ["control", "controllers", "--person", "tablet=anna"],
                      ["control", "controllers", "--admin-here", "tablet=on"]):
            with self.subTest(words):
                self.assertIn("wants a yes at a terminal", str(self.said(*words)[0]))
        for words in (["backups", "papaya"], ["control", "controllers"]):
            self.assertIn(net, self.said(*words)[0])

    def test_the_working_folders_network_is_never_passed_by(self):
        default = self.network("kiwi")
        other = self.network("kiwi2")
        front.use(default)
        os.chdir(os.path.dirname(other))
        got, _err = self.said("machine", "off", "m1")
        self.assertIsInstance(got, KiwiError)
        self.assertIn("this folder is the network ~/kiwi2/fleet.yaml; name it", str(got))
        self.assertEqual(self.said("status", "fleet.yaml", "m1")[0], ["status", "fleet.yaml", "m1"])
        os.chdir(os.path.dirname(default))                                      # the default's own folder: fine
        self.assertEqual(self.said("status")[0], ["status", default])

    def test_build_and_sources_keep_their_own_word_in_a_networks_folder(self):
        """With no default anywhere, `build` and `sources` say themselves what they need (build: the starter stick),
        also in a folder that holds a fleet.yaml (tests/cli.sh): no network is put in, none is guessed."""
        other = self.network("kiwi2")
        os.chdir(os.path.dirname(other))
        with mock.patch.object(front, "default_network", lambda: (None, [])):
            self.assertEqual(self.said("build")[0], ["build"])
            self.assertEqual(self.said("sources")[0], ["sources"])

    def test_an_unset_variable_in_a_script_reaches_no_machine(self):
        self.network()
        got, err = self.said("remove", "m1")                                    # kiwi-server remove $NET m1, NET unset
        self.assertIsInstance(got, KiwiError)
        self.assertTrue(err.startswith("network: "), err)

    def test_a_machines_folder_in_output_is_no_network(self):
        net = self.network()
        os.makedirs("papaya")                                                   # ~/kiwi/output/papaya and the like
        self.assertEqual(self.said("apply", "papaya", answer="y")[0], ["apply", net, "papaya"])
        os.makedirs("other")
        open(os.path.join("other", "fleet.yaml"), "w").close()                  # a folder that holds a network: it
        self.assertEqual(self.said("status", "other")[0], ["status", os.path.join("other", "fleet.yaml")])

    def test_kiwi_fleet_may_name_a_folder(self):
        net = self.network()
        os.environ["KIWI_FLEET"] = os.path.dirname(net)
        self.assertEqual(self.said("status")[0], ["status", net])


class TestEveryCommandIsClassified(Home):
    """With a default network, only forms that read run without a question (front.READS); every other form asks and
    takes no --yes. Walks every command the parser knows with every choice of its words: a command added later fails
    here until it is put in READS or ASKS."""

    def forms(self, sub):
        """[positionals without the network]: one per choice of each word that has choices, a name for the others."""
        out = [[]]
        for a in sub._actions:
            if a.option_strings or a.dest == "fleet" or a.nargs in ("*", "?"):
                continue
            out = [f + [c] for f in out for c in (list(a.choices) if a.choices else ["papaya"])]
        return out

    def test_every_command_that_takes_a_network(self):
        net = self.network()
        subs = front._subs(self.parser)
        unclassified, wrong = [], []
        for name, sub in sorted(subs.items()):
            slot, _optional = front.network_slot(sub)
            canon = sub.prog.split()[-1]
            if slot is None:
                continue
            if canon not in front.READS and canon not in front.ASKS:
                unclassified.append(canon)
            self.assertFalse(canon in front.READS and canon in front.ASKS, canon)
            if name in front.NO_DEFAULT:
                continue
            takes_yes = "--yes" in sub._option_string_actions
            for given in self.forms(sub):
                words = [name] + given
                if (name, given[:1]) in (("device", ["qr"]), ("control", ["join"])):
                    continue                                                    # no network to them: never a default
                with contextlib.redirect_stderr(io.StringIO()), mock.patch.object(front, "ask", lambda q: False):
                    try:
                        got = front.with_network(words, self.parser)
                    except KiwiError as e:
                        got = e
                    if front.reads(canon, given, set()):
                        ok = got == [name] + given[:slot] + [net] + given[slot:]
                    else:
                        ok = isinstance(got, KiwiError) and "wants a yes at a terminal" in str(got)
                    if takes_yes and not front.reads(canon, given, {"yes"}):
                        try:
                            front.with_network(words + ["--yes"], self.parser)
                            ok = False
                        except KiwiError as e:
                            ok = ok and str(e).startswith("name the network to use --yes")
                if not ok:
                    wrong.append(" ".join(words))
        self.assertEqual(unclassified, [], "put each in front.READS (with the forms that only read) or front.ASKS")
        self.assertEqual(wrong, [])

    def test_what_only_reads_runs_without_a_question(self):
        net = self.network()
        with mock.patch.object(front, "ask", mock.Mock(side_effect=AssertionError("asked"))), \
                contextlib.redirect_stderr(io.StringIO()):
            for words in (["status"], ["list"], ["show", "papaya"], ["preview"], ["plan", "papaya"], ["logins"],
                          ["history", "papaya"], ["parts"], ["backups", "papaya"], ["vps", "list"], ["vps", "probe"],
                          ["vps", "snapshots", "sorbet"], ["validate"], ["render"], ["sources"], ["sources", "list"],
                          ["next"], ["secrets", "show", "papaya"], ["container", "papaya", "kn-nginx", "logs"],
                          ["control", "activity"], ["unlock"], ["nbde"], ["rotate"], ["onion"], ["access"]):
                with self.subTest(words):
                    self.assertIn(net, front.with_network(words, self.parser))


class TestCompletionKeepsToItsNetwork(unittest.TestCase):
    """The review of #746: completion asks the network the line names (~ and a folder too), offers nothing for a path
    that is no network, asks at most two seconds with KIWI_COMPLETING, runs under set -u."""
    PATH = os.path.join(ROOT, "data", "bash-completion", "kiwi-server")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.makedirs(os.path.join(self.tmp, "bin"))
        os.makedirs(os.path.join(self.tmp, "kiwi2"))
        open(os.path.join(self.tmp, "kiwi2", "fleet.yaml"), "w").close()
        stub = os.path.join(self.tmp, "bin", "kiwi-server")         # names its machines after the network asked
        with open(stub, "w") as f:
            f.write('#!/bin/sh\n[ "$2" = --porcelain ] && n=default || n=$(basename "$(dirname "$2")")\n'
                    'echo "  \\"name\\": \\"$n-${KIWI_COMPLETING:-no}\\","\n')
        os.chmod(stub, 0o755)

    def complete(self, *words, strict=False):
        script = ('%ssource %s; COMP_WORDS=(%s); COMP_CWORD=%d; _kiwi_server; printf "%%s\\n" "${COMPREPLY[@]}"'
                  % ("set -u; " if strict else "", shlex.quote(self.PATH), " ".join(shlex.quote(w) for w in words),
                     len(words) - 1))
        env = dict(os.environ, HOME=self.tmp, PATH=os.path.join(self.tmp, "bin") + ":" + os.environ["PATH"])
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True, env=env,
                              cwd=self.tmp).stdout.split()

    def test_the_network_on_the_line(self):
        self.assertEqual(self.complete("kiwi-server", "status", "~/kiwi2/fleet.yaml", ""), ["kiwi2-1"])
        self.assertEqual(self.complete("kiwi-server", "status", "~/kiwi2", ""), ["kiwi2-1"])
        self.assertEqual(self.complete("kiwi-server", "status", os.path.join(self.tmp, "kiwi2", "fleet.yaml"), ""),
                         ["kiwi2-1"])
        self.assertEqual(self.complete("kiwi-server", "status", "~/nothing/fleet.yaml", ""), [])
        self.assertEqual(self.complete("kiwi-server", "status", "bin/kiwi-server2", ""), [])
        self.assertEqual(self.complete("kiwi-server", "status", "papaya", ""), ["default-1"])
        self.assertEqual(self.complete("kiwi-server", "status", ""), ["default-1"])
        self.assertEqual(self.complete("kiwi-server", "status", "./"), [])      # a path typed: no machines asked

    def test_under_set_u(self):
        self.assertIn("update", self.complete("kiwi-server", "", strict=True))
        self.assertEqual(self.complete("kiwi-server", "status", "~/kiwi2", "", strict=True), ["kiwi2-1"])

    def test_completing_fetches_nothing_and_makes_no_seed(self):
        from kiwiserver import config, sources
        with mock.patch.dict(os.environ, {"KIWI_COMPLETING": "1"}), \
                mock.patch.object(sources, "fetch", mock.Mock(side_effect=AssertionError("fetched"))):
            fleet = mock.Mock(module_sources=[{"name": "games", "url": "https://example.org/g.git", "commit": "a" * 40}])
            self.assertEqual(sources.folders(fleet, cache=self.tmp), [])
            path = os.path.join(self.tmp, "kiwi2", "fleet.yaml")
            with open(path, "w") as f:
                f.write("hosts:\n  papaya: {role: node}\n")
            f = config.Fleet.load(path)
            with self.assertRaisesRegex(KiwiError, "no seed yet"):
                f.seed()
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "kiwi2", "secrets", "seed")))


class Page:
    """A stand-in for the control node's API: the jobs it starts are named job1, job2 …; `meta` says what each job
    is (GET /api/jobs/ID), `listed` what GET /api/jobs lists, `answers` answer the job-log questions in turn."""
    def __init__(self, answers, meta=None, listed=()):
        self.answers, self.meta, self.listed, self.asked, self.jobs = list(answers), meta or {}, list(listed), [], 0

    def call(self, method, path, body=None):
        self.asked.append((method, path.split("?")[0], body))
        if method == "POST" and path == "/api/jobs":
            self.jobs += 1
            return 200, {"job": "job%d" % self.jobs}
        if path.startswith("/api/jobs/") and "/log" not in path:
            return 200, dict({"id": path.rsplit("/", 1)[1], "action": "update"}, **self.meta.get(path.rsplit("/", 1)[1], {}))
        if path == "/api/jobs":
            got = self.listed.pop(0) if self.listed else (200, {"jobs": []})
            return got
        return self.answers.pop(0)


class Machine:
    def __init__(self, name, modules=()):
        self.name, self.modules = name, list(modules)


class Fleet:
    """What cmd_update reads of a network: its folder, its machines (the one with `control` runs the control node)."""
    def __init__(self, path, names, control=""):
        self.path, self.dir = path, os.path.dirname(path)
        self.hosts = {n: Machine(n, ["control"] if n == control else []) for n in names}

    def select(self, names):
        for n in names:
            if n not in self.hosts:
                raise KiwiError("no such machine in fleet.yaml: %s" % n)
        return [self.hosts[n] for n in names or self.hosts]


class TestUpdateIsUpdateNetwork(Home):
    """`update` does what the page's Update network does: its job on the control node, or here the same apply."""
    LISTED = [{"name": "sorbet", "phase": "applied"}, {"name": "damson", "phase": "applied"},
              {"name": "papaya", "phase": "applied"}, {"name": "quince", "phase": "install"}]

    def setUp(self):
        super().setUp()
        self.net = self.network()
        self.fleet = Fleet(self.net, [h["name"] for h in self.LISTED], control="damson")
        for name, value in (("load", lambda args, need_roles=True: (self.fleet, None, None)),
                            ("cmd_list", lambda args: print(json.dumps({"hosts": self.LISTED})))):
            p = mock.patch.object(cli, name, value)
            p.start()
            self.addCleanup(p.stop)
        os.environ.pop("KIWI_NO_FORWARD", None)
        os.environ.pop("KIWI_CONTROL_HOST", None)
        yes = mock.patch.object(front, "ask", lambda question: True)        # (a person says yes to the default network)
        yes.start()
        self.addCleanup(yes.stop)

    def applied(self, *words):
        """The apply's arguments, as the parser gives them (without its handler, which is the stand-in here)."""
        got = []
        with mock.patch.object(cli, "cmd_apply", got.append):
            rc, out, err = self.main(*words)
        self.assertEqual(rc, 0, err)
        return [{k: v for k, v in vars(a).items() if k != "fn"} for a in got]

    @staticmethod
    def parsed(argv):
        return {k: v for k, v in parse(argv).items() if k != "fn"}

    def test_kiwi_server_keeps_a_ticked_master_distinct_from_update_network(self):
        import ast
        with open(os.path.join(ROOT, "gui", "kiwi-server-gui")) as fh:
            tree = ast.parse(fh.read())
        dialog, win = mock.Mock(), mock.Mock()
        env = dict(os=os, gui_conf=lambda: {}, Adw=mock.Mock())
        env["Adw"].AlertDialog.return_value = dialog
        methods = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in ("update_all", "update_ticked", "via_control_node")]
        exec(compile(ast.Module(methods, []), "kiwi-server-gui", "exec"), env)
        win.doc.path, win.status = self.net, {"gate": {}, "gate-b": {}}
        win.doc.hosts.return_value = list(win.status)
        win.phase_of = lambda name: "applied" if name == "gate" else "install"
        self.on_node_file()
        for action, button, names in (("update_all", "go", []), ("update_ticked", "update", ["gate"])):
            with self.subTest(action=action):
                win.ticked = names
                env[action](win)
                dialog.connect.call_args.args[1](dialog, button)
                args = win.spawn.call_args.args[0]
                self.assertEqual(env["via_control_node"](win, args), ["control", "run", self.net, "update"] + names)
                local = cli.build_parser().parse_args(args)
                self.assertEqual(local.hosts, ["gate"])
                self.assertEqual(getattr(local, "network_update", False), not names)

    def test_without_a_control_node_the_apply_the_job_runs_here(self):
        self.fleet = Fleet(self.net, [h["name"] for h in self.LISTED])     # no machine runs the control node
        self.assertEqual(cli.update_argv(self.net, self.fleet),
                         ["apply", self.net, "--network-update", "--update", "--careful", "--reboot", "sorbet", "damson", "papaya"])
        got = self.applied("update")                    # the machines set up, in the network's order
        self.assertEqual(got, [self.parsed(["apply", self.net, "--network-update", "--update", "--careful", "--reboot", "sorbet", "damson", "papaya"])])
        got = self.applied("update", "papaya", "damson")
        self.assertEqual(got, [self.parsed(["apply", self.net, "--update", "--careful", "--reboot", "damson", "papaya"])])

    def test_a_control_node_this_copy_has_not_joined_is_not_passed_by(self):
        rc, out, err = self.main("update")              # damson runs it, and there is no control/remote here
        self.assertEqual(rc, 1)
        self.assertIn("this network has a control node (damson): join it as a controller", err)
        self.assertIn("KIWI_NO_FORWARD=1", err)
        os.environ["KIWI_NO_FORWARD"] = "1"             # updated from here on purpose: the job's apply, its node last
        self.assertEqual(self.applied("update"), [self.parsed(["apply", self.net, "--network-update", "--update", "--careful", "--reboot",
                                                               "sorbet", "papaya", "damson"])])
        self.on_node_file()                             # joined, and still kept here
        self.assertEqual(len(self.applied("update")), 1)

    def test_the_selection_is_the_control_nodes(self):
        from kiwiserver import control
        self.assertEqual(control.update_hosts(self.LISTED, (), {"damson"}), ["sorbet", "papaya", "damson"])
        self.assertEqual(control.update_hosts(self.LISTED, ["quince", "sorbet"]), ["sorbet", "quince"])
        with self.assertRaisesRegex(KiwiError, "no machine is set up yet"):
            control.update_hosts([{"name": "quince", "phase": "install"}])

    def test_a_name_that_is_no_machine_is_said(self):
        rc, _out, err = self.main("update", "papya")
        self.assertEqual(rc, 1)
        self.assertIn("no such machine", err)

    def on_node_file(self):
        os.makedirs(os.path.join(self.fleet.dir, "control"), exist_ok=True)
        with open(os.path.join(self.fleet.dir, "control", "remote"), "w") as f:
            json.dump({"url": "https://control.damson.home"}, f)

    def on_node(self, page):
        self.on_node_file()
        from kiwiserver import controlsync as cs
        out = []
        with mock.patch.object(cs, "api_for", lambda fleet_dir, key=None, **k: (page, "key")), \
                mock.patch.object(cs, "push_api", lambda *a, **k: None), mock.patch.object(cs, "pull_api", lambda *a, **k: None), \
                mock.patch.object(cs.time, "sleep", lambda s: None), mock.patch.object(cli, "cmd_apply", out.append):
            rc, said, err = self.main(*(["update"] + page.hosts))
        self.assertEqual(out, [])                       # nothing applied from here
        return rc, said, err

    def test_with_a_control_node_its_update_job_is_asked(self):
        page = Page([(200, {"text": "sorbet: updated\n", "offset": 16, "state": "running"}),
                     (200, {"text": "", "offset": 16, "state": "ok"})])
        page.hosts = []
        rc, said, err = self.on_node(page)
        self.assertEqual(rc, 0, err)
        self.assertEqual(page.asked[0], ("POST", "/api/jobs", {"action": "update", "hosts": []}))
        self.assertIn("sorbet: updated", said)
        self.assertIn("the control node does it", said)

    def test_named_machines_narrow_the_job(self):
        page = Page([(200, {"text": "", "offset": 0, "state": "ok"})])
        page.hosts = ["papaya"]
        rc, _said, err = self.on_node(page)
        self.assertEqual(rc, 0, err)
        self.assertEqual(page.asked[0], ("POST", "/api/jobs", {"action": "update", "hosts": ["papaya"]}))

    def test_its_own_update_first_then_the_update_it_hands_over(self):
        page = Page([(200, {"text": "control node to 2.360.0\n", "offset": 24, "state": "running"}), (502, {}),
                     (200, {"text": "", "offset": 24, "state": "restarted"}),      # back: its restart ended that job
                     (200, {"text": "papaya: updated\n", "offset": 16, "state": "running"}),
                     (200, {"text": "", "offset": 16, "state": "ok"})],
                    meta={"job1": {"action": "self-update", "user": "anna", "hosts": ["damson"]}},
                    listed=[(200, {"jobs": [{"id": "job0", "action": "update"}]}), (401, {}),
                            (200, {"jobs": [{"id": "job0", "action": "update"},
                                            {"id": "job2", "action": "update", "user": "bo", "hosts": ["lime"]},
                                            {"id": "job3", "action": "update", "user": "anna", "hosts": ["papaya", "damson"], "self_job": "job0"},
                                            {"id": "job7", "action": "update", "user": "anna", "hosts": ["papaya", "damson"], "self_job": "job1"}]})])
        page.hosts = []
        rc, said, err = self.on_node(page)
        self.assertEqual(rc, 0, err)
        self.assertIn("control node to 2.360.0", said)
        self.assertIn("the network's update, as job job7", said)
        self.assertIn("papaya: updated", said)
        self.assertEqual(page.asked[-1][1], "/api/jobs/job7/log")
        self.assertEqual([a[1] for a in page.asked if a[0] == "POST"], ["/api/jobs"])     # asked once

    def test_its_own_update_that_failed_ends_it(self):
        page = Page([(200, {"text": "", "offset": 0, "state": "failed"})], meta={"job1": {"action": "self-update"}})
        page.hosts = []
        rc, _said, _err = self.on_node(page)
        self.assertEqual(rc, 1)

    def test_apply_update_is_as_before(self):
        argv = ["apply", F, "--update", "papaya"]
        self.assertEqual(self.rewrite(*argv), argv)
        self.assertIs(parse(argv)["fn"], cli.cmd_apply_or_preview)               # (cmd_apply, unless --dry-run asks for its preview)
        with mock.patch.object(cli, "cmd_apply", return_value=None) as applied, mock.patch.object(cli, "cmd_plan") as preview:
            args = PARSER.parse_args(argv)
            args.fn(args)
        self.assertEqual((applied.call_count, preview.call_count), (1, 0))
        self.assertEqual(self.rewrite("update"), ["update", self.net])           # the default network, as any command


class TestOldSpellings(Home):
    def test_the_table_is_real(self):
        for argv in OLD_SPELLINGS:
            with self.subTest(argv):
                parse(argv)

    def test_old_spellings_go_through_untouched_whatever_the_default(self):
        cases = {"none known": lambda: None,
                 "two known": lambda: (self.network("kiwi"), self.network("kiwi-2")),
                 "three known": lambda: self.network("kiwi-3"),
                 "KIWI_FLEET": lambda: os.environ.__setitem__("KIWI_FLEET", self.network("kiwi-4"))}
        for name, setup in cases.items():
            setup()
            for argv in OLD_SPELLINGS:
                with self.subTest(name, argv=argv):
                    got = self.rewrite(*argv)
                    self.assertEqual(got, argv)
                    self.assertEqual(parse(got), parse(argv))


class TestCompletionKnowsTheNewNames(unittest.TestCase):
    PATH = os.path.join(ROOT, "data", "bash-completion", "kiwi-server")

    def complete(self, *words):
        said = io.StringIO()            # what the commands and actions take: kiwi-server's own answer (completion)
        with contextlib.redirect_stdout(said):
            cli.main(["completion"])
        script = ('source %s; kiwi-server() { return 1; }; _KIWI_SERVER_TABLE=%s; COMP_WORDS=(%s); COMP_CWORD=%d; _kiwi_server; '
                  'printf "%%s\\n" "${COMPREPLY[@]}"'          # (no machines asked of a kiwi-server here)
                  % (shlex.quote(self.PATH), shlex.quote(said.getvalue()), " ".join(shlex.quote(w) for w in words), len(words) - 1))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout.split()

    def test_nouns_and_their_words(self):
        top = self.complete("kiwi-server", "")
        for noun in list(front.NOUNS) + ["update"]:
            self.assertIn(noun, top)
        for noun, rows in front.NOUNS.items():
            self.assertEqual(sorted(self.complete("kiwi-server", noun, "")), sorted(v for v, _a, _w, _o in rows))
        self.assertEqual(self.complete("kiwi-server", "machine", "re"), ["remove", "restart"])
        self.assertIn("--this-computer", self.complete("kiwi-server", "device", "add", "--th"))
        self.assertEqual(self.complete("kiwi-server", "app", "list", "/nonexistent.yaml", ""), [])


if __name__ == "__main__":
    unittest.main()
