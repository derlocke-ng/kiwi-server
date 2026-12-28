"""The hands on a master's VPN server (vpnserver.py): its files put there whole or not at all, the server started again as
kiwi-stack knows it, and the question which WireGuard key it runs with and which it starts with. The scripts run in a real sh
against stand-ins for podman, docker and systemctl."""
import fcntl
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import threading
import types
import unittest
from unittest import mock

from kiwiserver import backup, remote, rotate, util, wgplain
from kiwiserver.util import KiwiError
from test_wgplain import Fleet, master

OTHER = wgplain.new_key()
# (what a stand-in was called with, and whether it was given the folder's lock along: a container started with it would keep it)
LOG = '[ ! -e /proc/$$/fd/9 ] || echo "holds the folder" >> %(t)s/log\necho "%(name)s $*" >> %(t)s/log\n'


class OnTheMaster(unittest.TestCase):
    """A master `gate` whose stack folder is here, and its network's data."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.there, self.bin = os.path.join(self.tmp, "docker", "km-vpn-server"), os.path.join(self.tmp, "bin")
        self.env, self.cut = {"KIWI_STACK_ENV": os.path.join(self.tmp, "stack.env")}, None
        self.fleet = Fleet(os.path.join(self.tmp, "network"))
        self.m = master(self.fleet)
        self.m.role_settings = {"docker_dir": os.path.join(self.tmp, "docker")}
        wgplain.Peers(self.fleet, self.m).create("annas-phone")
        self.state = json.loads(util.read_text(wgplain.state_path(self.fleet, "gate")))
        self.tool("podman", 'case "$1" in\n  ps) [ ! -e %(t)s/ps ] || cat %(t)s/ps; [ -e %(t)s/ps ] ;;\n'
                  '  exec) case "$*" in *"wg show wg0 public-key") cat %(t)s/key ;; *) exit 1 ;; esac ;;\n  *) exit 1 ;;\nesac\n')
        self.tool("docker", "exit 1\n")
        self.tool("cmp", "exit 127\n")              # (not on every machine, nor in the control image)
        self.tool("systemctl", "[ ! -e %(t)s/no-unit ]\n")

    def tool(self, name, text):
        self.put("bin/" + name, "#!/bin/sh\n" + (LOG + text) % {"t": self.tmp, "name": name})
        os.chmod(os.path.join(self.bin, name), 0o755)

    def put(self, rel, text):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        util.write_text(path, text, 0o600)

    def runner(self, argv, input=None, **_kw):
        return subprocess.run(["sh", "-c", shlex.split(argv[-1])[-1]], input=input if input is None else input[:self.cut],
                              capture_output=True, timeout=30,
                              env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], **self.env))

    def files(self):
        """What lies in the VPN server's folder there."""
        out = {}
        for n in sorted(os.listdir(self.there)) if os.path.isdir(self.there) else []:
            p = os.path.join(self.there, n)
            if not os.path.islink(p):
                out[n] = util.read_text(p)
        return out

    def log(self):
        p = os.path.join(self.tmp, "log")
        return util.read_text(p).splitlines() if os.path.exists(p) else []

    def standby(self):
        return types.SimpleNamespace(name="gate-b", standby_of="gate", modules=["vpn-server"], fleet=self.fleet, cfg={},
                                     role_settings=self.m.role_settings, module_settings={"vpn-server": {"wg_easy": True}})

    def writers(self):
        """{what puts files onto a master: (whether it starts the server again, the call)}: each with something new to put."""
        easy = master(self.fleet, wg_easy=True)
        easy.role_settings = self.m.role_settings
        self.fleet.hosts["gate"] = self.m
        new = wgplain.new_key()
        return {
            "a plain master's peers": (False, lambda: wgplain.push(self.m, "root@gate", self.runner)),
            "a new server key": (True, lambda: rotate._master_put(easy, "root@gate", new[0], new[1], self.runner)),
            "a device's key": (True, lambda: backup.give_key(easy, "root@gate", "annas-phone", new[0], new[1], self.runner)),
            "a standby master's peers": (True, lambda: backup.put_back_wireguard(self.standby(), "root@gate-b", self.runner)),
        }

    def before(self):
        """The files a master has, from before: other ones than the network's data has now."""
        shutil.rmtree(self.there, True)
        old = json.loads(json.dumps(self.state))
        next(iter(old["clients"].values()))["address"] = "10.8.0.77"
        self.put("docker/km-vpn-server/wg0.json", json.dumps(old, indent=2) + "\n")
        self.put("docker/km-vpn-server/wg0.conf", wgplain.server_conf(old, "gate"))
        if os.path.exists(os.path.join(self.tmp, "log")):
            os.remove(os.path.join(self.tmp, "log"))
        return self.files()


class TestWholeFiles(OnTheMaster):
    def test_what_arrives_whole_is_there_and_nothing_beside_it(self):
        for what, (again, put) in self.writers().items():
            with self.subTest(what):
                had = self.before()
                put()
                now = self.files()
                self.assertEqual(sorted(now), ["wg0.conf", "wg0.json"])
                self.assertNotEqual(now["wg0.json"], had["wg0.json"])
                self.assertEqual({oct(os.stat(os.path.join(self.there, n)).st_mode & 0o77) for n in now}, {"0o0"})
                self.assertEqual("systemctl try-restart km-vpn-server.service" in self.log(), again)
                self.assertNotIn("holds the folder", self.log())
        self.assertEqual(self.files()["wg0.json"], util.read_text(wgplain.state_path(self.fleet, "gate")))

    def test_a_part_of_them_changes_nothing_and_starts_nothing(self):
        for what, (_again, put) in self.writers().items():
            for self.cut in (0, 40, -20):
                with self.subTest(what, cut=self.cut):
                    had = self.before()
                    with self.assertRaisesRegex(KiwiError, "only a part of the VPN server's files arrived"):
                        put()
                    self.assertEqual(self.files(), had)
                    self.assertFalse([x for x in self.log() if "restart" in x or "kill" in x])

    def test_a_full_disk_changes_nothing_and_starts_nothing(self):
        """(every file made there is /dev/full: a write to it says that no space is left)"""
        self.tool("mktemp", 'f="$1.$$"\nln -s /dev/full "$f" && echo "$f"\n')
        for what, (_again, put) in self.writers().items():
            with self.subTest(what):
                had = self.before()
                for n in had:
                    os.symlink("/dev/full", os.path.join(self.there, n + ".new"))
                with self.assertRaisesRegex(KiwiError, "No space left on device"):
                    put()
                self.assertEqual(self.files(), had)
                self.assertFalse([x for x in self.log() if "restart" in x or "kill" in x])

    def test_a_file_that_cannot_be_put_in_its_place_is_said(self):
        self.tool("mv", "echo 'mv: cannot move: Input/output error' >&2\nexit 1\n")
        for what, (_again, put) in self.writers().items():
            with self.subTest(what):
                had = self.before()
                with self.assertRaisesRegex(KiwiError, "Input/output error"):
                    put()
                self.assertEqual(self.files(), had)

    def test_one_puts_files_there_at_a_time(self):
        """A plain master's two files belong together: two writers at once could leave one of each."""
        had = self.before()
        folder = os.open(self.there, os.O_RDONLY)
        self.addCleanup(os.close, folder)
        fcntl.flock(folder, fcntl.LOCK_EX)
        waits = threading.Thread(target=self.writers()["a plain master's peers"][1])
        waits.start()
        waits.join(1.5)
        self.assertTrue(waits.is_alive())
        self.assertEqual({n: t for n, t in self.files().items() if n in had}, had)
        fcntl.flock(folder, fcntl.LOCK_UN)
        waits.join(20)
        self.assertFalse(waits.is_alive())
        self.assertEqual(self.files()["wg0.conf"], util.read_text(wgplain.conf_path(self.fleet, "gate")))


class TestStartedAgain(OnTheMaster):
    def test_by_the_runtime_and_the_prefix_this_machine_has(self):
        self.put("stack.env", "STACK_RUNTIME=docker\nSTACK_PREFIX=lab\n")
        writers = [(w, put) for w, (again, put) in self.writers().items() if again]
        for what, put in writers:
            with self.subTest(what):
                self.before()
                put()
                self.assertIn("systemctl try-restart lab-vpn-server.service", self.log())
                self.assertFalse([x for x in self.log() if "km-vpn-server" in x or x.startswith("podman")])
        self.put("no-unit", "")             # (docker has no units: its container)
        for what, put in writers:
            with self.subTest(what + ", docker"):
                self.before()
                put()
                self.assertIn("docker restart lab-vpn-server", self.log())

    def test_a_one_time_place_ends_by_them_too(self):
        sent = []
        for h in (self.m, master(Fleet(self.tmp), wg_easy=True)):
            backup.end_key_at(h, "root@gate", "annas-phone", OTHER[1], 1765203300, runner=lambda argv, **kw: (
                sent.append(shlex.split(argv[-1])[-1]), subprocess.CompletedProcess(argv, 0, b"ends\n", b""))[1])
        self.put("stack.env", "STACK_RUNTIME=docker\nSTACK_PREFIX=lab\n")
        self.tool("docker", "exit 0\n")
        for script in sent:
            text = script.split("<<'KIWI_END'\n")[1].split("KIWI_END\n")[0].replace("/etc/", self.tmp + "/etc/")
            self.assertEqual(subprocess.run(["sh", "-n", "-c", text]).returncode, 0)
            self.put("log", "")
            subprocess.run(["sh", "-c", text], capture_output=True,
                           env=dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], **self.env))
            ran = [x for x in self.log() if x.startswith(("docker", "podman"))]
            self.assertTrue(ran)
            self.assertFalse([x for x in ran if not x.startswith("docker exec -i lab-vpn-server ")], ran)


    def test_a_plain_masters_peers_that_are_there_already_are_not_written_again(self):
        push = self.writers()["a plain master's peers"][1]
        self.before()
        self.assertTrue(push())
        had = [os.stat(os.path.join(self.there, n)).st_ino for n in ("wg0.conf", "wg0.json")]
        self.assertFalse(push())
        self.assertEqual([os.stat(os.path.join(self.there, n)).st_ino for n in ("wg0.conf", "wg0.json")], had)
        self.assertEqual(len(self.files()), 2)


class TestAnOrdinaryRestore(OnTheMaster):
    """backup.put_back_wireguard, as an apply and a change of the devices call it."""

    def test_a_master_that_has_its_state_keeps_it_and_one_without_gets_it_with_nothing_started(self):
        easy = master(self.fleet, wg_easy=True)
        easy.role_settings = self.m.role_settings
        self.before()
        os.remove(os.path.join(self.there, "wg0.conf"))
        had = self.files()
        self.assertFalse(backup.put_back_wireguard(easy, "root@gate", self.runner))
        self.assertEqual((self.files(), self.log()), (had, []))
        shutil.rmtree(os.path.dirname(self.there))
        self.addCleanup(os.umask, os.umask(0o022))
        self.assertTrue(backup.put_back_wireguard(easy, "root@gate", self.runner))
        self.assertEqual({os.stat(d).st_mode & 0o777 for d in (self.there, os.path.dirname(self.there))}, {0o755})
        self.assertEqual(self.files(), {"wg0.json": util.read_text(wgplain.state_path(self.fleet, "gate"))})
        self.assertEqual(self.log(), [])
        # back from plain WireGuard: the network's data is newer than the file wg-easy left
        self.before()
        self.assertTrue(backup.put_back_wireguard(easy, "root@gate", self.runner))
        self.assertEqual(self.files()["wg0.json"], util.read_text(wgplain.state_path(self.fleet, "gate")))
        self.assertEqual(self.log(), [])

    def test_a_standby_that_has_the_masters_peers_is_not_started_again(self):
        self.before()
        self.assertTrue(backup.put_back_wireguard(self.standby(), "root@gate-b", self.runner))
        self.assertEqual(self.log(), ["systemctl try-restart km-vpn-server.service"])       # (one that does not run stays as it is)
        self.assertFalse(backup.put_back_wireguard(self.standby(), "root@gate-b", self.runner))
        self.assertEqual(self.log(), ["systemctl try-restart km-vpn-server.service"])


class TestWhatAMasterSays(OnTheMaster):
    """vpnserver.ask: the key it runs with, the one it starts with, and whether it runs: each known, none, or not known."""

    def setUp(self):
        super().setUp()
        self.easy = master(Fleet(self.tmp), wg_easy=True)
        self.easy.role_settings = self.m.role_settings
        self.key = self.state["server"]["publicKey"]
        self.other = json.loads(json.dumps(self.state))
        self.other["server"].update(privateKey=OTHER[0], publicKey=OTHER[1])
        self.put("ps", "km-pihole\nkm-vpn-server\n")
        self.put("key", self.key + "\n")
        self.on_disk(self.state)

    def on_disk(self, conf=None, beside=None):
        shutil.rmtree(self.there, True)
        os.makedirs(self.there)
        if conf is not None:
            self.put("docker/km-vpn-server/wg0.conf", conf if isinstance(conf, str) else wgplain.server_conf(conf, "gate"))
        beside = conf if beside is None and not isinstance(conf, str) else beside
        if beside:
            self.put("docker/km-vpn-server/wg0.json", beside if isinstance(beside, str) else json.dumps(beside, indent=2) + "\n")

    def ask(self, h=None):
        from kiwiserver import vpnserver
        got = vpnserver.ask(h or self.m, "root@gate", self.runner)
        return got.on, got.running, got.saved, got.split, "; ".join(got.why)

    def test_it_runs_and_starts_with_the_same_key(self):
        for h in (self.m, self.easy):
            self.assertEqual(self.ask(h), (True, self.key, self.key, False, ""))
        self.put("key", OTHER[1] + "\n")            # it was not loaded: each is said for itself
        for h in (self.m, self.easy):
            self.assertEqual(self.ask(h), (True, OTHER[1], self.key, False, ""))
        self.assertFalse([x for x in self.log() if "restart" in x or "kill" in x])

    def test_a_stopped_server_has_no_key_and_its_file_still_says_the_next(self):
        self.put("ps", "km-pihole\n")
        self.assertEqual(self.ask(), (False, "", self.key, False, ""))
        shutil.rmtree(self.there)                   # a master from RAM that started anew
        self.assertEqual(self.ask(), (False, "", "", False, ""))
        self.assertEqual(self.ask(self.easy), (False, "", "", False, ""))

    def test_one_that_runs_and_gives_no_key_is_not_a_stopped_one(self):
        os.remove(os.path.join(self.tmp, "key"))
        self.assertEqual(self.ask(), (True, None, self.key, False, "its VPN server does not say which WireGuard key it runs with"))
        self.put("key", "Unable to access interface: No such device\n%s\n" % self.key)
        self.assertEqual(self.ask()[:2], (True, None))
        self.put("key", "(none)\n")                 # its interface is there without a key
        self.assertEqual(self.ask()[:2], (True, ""))

    def test_a_runtime_that_does_not_answer_is_not_a_stopped_server(self):
        os.remove(os.path.join(self.tmp, "ps"))
        os.remove(os.path.join(self.tmp, "key"))
        self.assertEqual(self.ask(), (None, None, self.key, False, "it does not say whether its VPN server runs"))
        self.put("key", self.key + "\n")            # (the list does not come, the key does)
        self.assertEqual(self.ask()[:2], (True, self.key))

    def test_the_two_files_of_a_plain_master_that_do_not_belong_together(self):
        self.on_disk(self.other, self.state)
        self.assertEqual(self.ask()[2:], (OTHER[1], True, ""))
        self.on_disk(wgplain.server_conf(self.state, "gate"))       # wg0.json is missing
        self.assertEqual(self.ask()[2:], (self.key, True, ""))
        self.on_disk(self.state, "{")
        self.assertEqual(self.ask()[2:], (self.key, True, ""))

    def test_a_file_that_is_not_whole_says_no_key(self):
        conf, easy = wgplain.server_conf(self.state, "gate"), json.dumps(self.state, indent=2)
        for text in ("", conf[:conf.index("[Interface]")], conf[:-9], conf.replace(self.state["server"]["privateKey"], "short"),
                     "\n".join(x for x in conf.split("\n") if not x.startswith("# PublicKey"))):
            self.on_disk(text)
            self.assertEqual(self.ask()[2:], (None, False, "wg0.conf is not whole"), text)
        inner = json.dumps(dict(self.state, server=dict(self.state["server"], more={"a": 1})))
        for text in ("", easy[:-20], inner[:inner.index("}") + 1], "[]", json.dumps(dict(self.state, server=None)),
                     json.dumps(dict(self.state, server=dict(self.state["server"], privateKey=None))), json.dumps(dict(self.state, clients=None))):
            self.on_disk(None, text or " ")
            self.assertEqual(self.ask(self.easy)[2:], (None, False, "wg0.json is not whole"), text)

    def test_the_key_a_file_names_has_to_be_the_one_in_it(self):
        self.on_disk(wgplain.server_conf(self.state, "gate").replace("# PublicKey = " + self.key, "# PublicKey = " + OTHER[1]))
        self.assertEqual(self.ask()[2:], (None, False, "wg0.conf names another WireGuard key than the one in it"))
        wrong = json.loads(json.dumps(self.state))
        wrong["server"]["publicKey"] = OTHER[1]
        self.on_disk(None, wrong)
        self.assertEqual(self.ask(self.easy)[2:], (None, False, "wg0.json names another WireGuard key than the one in it"))
        # a client's private key before the server's is not the server's
        first = {"clients": {"x": {"name": "x", "privateKey": OTHER[0], "publicKey": OTHER[1]}}, "server": self.state["server"]}
        self.on_disk(None, first)
        self.assertEqual(self.ask(self.easy)[2:], (self.key, False, ""))

    def test_a_file_that_cannot_be_read_is_not_a_missing_one(self):
        self.on_disk()
        for n in ("wg0.conf", "wg0.json"):
            os.makedirs(os.path.join(self.there, n))
        self.assertEqual(self.ask()[2:], (None, False, "wg0.conf cannot be read"))
        self.assertEqual(self.ask(self.easy)[2:], (None, False, "wg0.json cannot be read"))

    def test_the_machines_own_runtime_and_prefix_are_asked(self):
        self.put("stack.env", "STACK_RUNTIME=docker\nSTACK_PREFIX=lab\n")
        self.tool("docker", 'case "$*" in ps*) echo lab-vpn-server ;; "exec lab-vpn-server wg show wg0 public-key") echo %s ;; *) exit 1 ;; esac\n'
                  % OTHER[1])
        self.assertEqual(self.ask()[:2], (True, OTHER[1]))
        self.assertFalse([x for x in self.log() if x.startswith("podman")])

    def test_an_answer_that_breaks_off_leaves_the_rest_not_known(self):
        from kiwiserver import vpnserver
        whole = self.runner(["", "sudo sh -c " + shlex.quote(vpnserver._ASK_SH.replace("@CONF@", self.there + "/wg0.conf")
                                                          .replace("@JSON@", self.there + "/wg0.json"))]).stdout.splitlines(True)
        self.assertEqual(len(whole), 4)
        for n, want in ((0, (None, None, None)), (1, (True, None, None)), (2, (True, self.key, None)), (3, (True, self.key, self.key))):
            with mock.patch.object(remote, "run", lambda *a, **k: b"".join(whole[:n])):
                self.assertEqual(self.ask()[:3], want)
        with mock.patch.object(remote, "run", side_effect=KiwiError("root@gate: Connection timed out")):
            with self.assertRaisesRegex(KiwiError, "timed out"):        # the machine itself: not its VPN server
                self.ask()

    def test_no_answer_and_no_error_shows_a_private_key(self):
        from kiwiserver import vpnserver
        for text in (json.dumps(self.state), json.dumps(self.state)[:-3]):
            self.on_disk(None, text)
            self.assertNotIn(self.state["server"]["privateKey"], repr(vars(vpnserver.ask(self.easy, "root@gate", self.runner))))


if __name__ == "__main__":
    unittest.main()
