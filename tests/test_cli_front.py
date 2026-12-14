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
    ["unlock", F, "papaya", "--window"],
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
    ["firmware", F, "papaya", "--yes", "--only", "tok1"],
    ["netboot", F, "papaya", "--queue", "/state/netboot", "--book", "/state/book"],
    ["wake", F, "papaya"],
    ["ring", F, "papaya", "window"],
    ["mtu", F, "papaya", "--write"],
    ["client", "iso", F, "anna-pc", "--output", "/state/anna-pc.iso", "--join-stdin"],
    ["federate", F, "--invite", "/state/link.json"],
    ["federate", F, "--accept", "/state/link.json"],
    ["access", F, "--porcelain"],
    # Kiwi Server
    ["sshca", F],
    ["secrets", "init", F],
    ["secrets", "move-pq", F],
    ["secrets", "forget", F, "papaya", "vpn-server.wg_password"],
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
            ("machine remove papaya --yes", ["remove", net, "papaya", "--yes"]),
            ("machine restart papaya --yes", ["power", net, "papaya", "restart", "--yes"]),
            ("machine restart /srv/b/fleet.yaml papaya", ["power", "/srv/b/fleet.yaml", "papaya", "restart"]),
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
            ("app move nextcloud papaya fig --yes", ["move", net, "nextcloud", "papaya", "fig", "--yes"]),
            ("app switchover vault --yes", ["switchover", net, "vault", "--yes"]),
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
        self.assertEqual(self.rewrite("machine", "restart", "--help"), ["power", "--help"])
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
        self.assertEqual((got["default"], got["why"]), (two, "set with kiwi-server network use"))
        self.assertEqual(sorted(got["networks"]), sorted([one, two, three]))
        os.remove(two)
        with self.assertRaisesRegex(KiwiError, "The default, .*kiwi-2/fleet.yaml .* is not there"):
            self.rewrite("status")                                              # never another one instead

    def test_network_use_wants_a_fleet_file(self):
        rc, _out, err = self.main("network", "use", os.path.join(self.tmp, "nothing"))
        self.assertEqual(rc, 1)
        self.assertIn("no fleet file at", err)
        self.assertFalse(os.path.exists(os.path.join(self.conf, "kiwi-server", "cli.json")))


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

    def test_without_a_control_node_the_apply_the_job_runs_here(self):
        self.assertEqual(cli.update_argv(self.net, self.fleet),
                         ["apply", self.net, "--update", "--careful", "--reboot", "sorbet", "papaya", "damson"])
        got = self.applied("update")                    # the set-up ones; the control node's own machine last
        self.assertEqual(got, [self.parsed(["apply", self.net, "--update", "--careful", "--reboot", "sorbet", "papaya", "damson"])])
        got = self.applied("update", "papaya", "damson")
        self.assertEqual(got, [self.parsed(["apply", self.net, "--update", "--careful", "--reboot", "papaya", "damson"])])
        os.environ["KIWI_NO_FORWARD"] = "1"             # a control node, kept here: the same apply
        self.on_node_file()
        self.assertEqual(self.applied("update"), [self.parsed(["apply", self.net, "--update", "--careful", "--reboot",
                                                               "sorbet", "papaya", "damson"])])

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
                    meta={"job1": {"action": "self-update"}},
                    listed=[(200, {"jobs": [{"id": "job0", "action": "update"}]}), (401, {}),
                            (200, {"jobs": [{"id": "job0", "action": "update"}, {"id": "job7", "action": "update"}]})])
        page.hosts = []
        rc, said, err = self.on_node(page)
        self.assertEqual(rc, 0, err)
        self.assertIn("control node to 2.360.0", said)
        self.assertIn("the network's update, as job job7", said)
        self.assertIn("papaya: updated", said)
        self.assertEqual([a[1] for a in page.asked if a[0] == "POST"], ["/api/jobs"])     # asked once

    def test_its_own_update_that_failed_ends_it(self):
        page = Page([(200, {"text": "", "offset": 0, "state": "failed"})], meta={"job1": {"action": "self-update"}})
        page.hosts = []
        rc, _said, _err = self.on_node(page)
        self.assertEqual(rc, 1)

    def test_apply_update_is_as_before(self):
        argv = ["apply", F, "--update", "papaya"]
        self.assertEqual(self.rewrite(*argv), argv)
        self.assertIs(parse(argv)["fn"], cli.cmd_apply)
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
        script = ('source %s; kiwi-server() { return 1; }; COMP_WORDS=(%s); COMP_CWORD=%d; _kiwi_server; '
                  'printf "%%s\\n" "${COMPREPLY[@]}"'          # (no machines asked of a kiwi-server here)
                  % (shlex.quote(self.PATH), " ".join(shlex.quote(w) for w in words), len(words) - 1))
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
