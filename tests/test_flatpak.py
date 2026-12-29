"""Kiwi Server as a Flatpak (packaging/flatpak/) does what the installed app does on this computer (backlog 140): the
same command lines, run on the computer through flatpak-spawn --host (util.on_host), and a USB stick written through
UDisks2. Stand-ins: a flatpak-spawn that runs what it is given here, the computer's programs as scripts that write
down how they were called, and a UDisks2 bus of made-up drives."""
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import own_network

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from kiwiserver import backup, card, cli, connect, setup, stick, store, targets, toolchain, unlock, util  # noqa: E402
from kiwiserver.targets.coreos_ram import live as ram  # noqa: E402
from test_app_changes import window_part  # noqa: E402
from test_first_use import answers  # noqa: E402

APP = "eu.kiwinetwork.KiwiServer"

# flatpak-spawn --host [--watch-bus] [--env=V=X]... CMD...: here, the command with those variables and the computer's
# programs (HOST_BIN) first on its PATH, and its call written down
SPAWN = """#!/bin/sh
echo "flatpak-spawn $*" >> "$KIWI_TEST_LOG"
[ "$1" = --host ] || exit 64
shift
while :; do
    case $1 in
        --watch-bus) shift ;;
        --env=*) export "${1#--env=}"; shift ;;
        *) break ;;
    esac
done
PATH=$HOST_BIN:$PATH exec "$@"
"""


class Sandbox(unittest.TestCase):
    """As inside the Flatpak: its /.flatpak-info, its app folder in XDG_RUNTIME_DIR, and the computer's programs in a
    folder of their own that only flatpak-spawn reaches; util.which does not see them."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-flatpak-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.info = os.path.join(self.tmp, ".flatpak-info")
        with open(self.info, "w") as f:
            f.write("[Application]\nname=%s\n" % APP)
        self.app_bin, self.host_bin = os.path.join(self.tmp, "app-bin"), os.path.join(self.tmp, "host-bin")
        os.makedirs(self.app_bin)
        os.makedirs(self.host_bin)
        self.run_dir = os.path.join(self.tmp, "run")
        os.makedirs(os.path.join(self.run_dir, "app", APP))
        self.log = os.path.join(self.tmp, "calls.log")
        open(self.log, "w").close()
        self.tool("flatpak-spawn", SPAWN, where=self.app_bin)
        self.tool("pkexec", 'exec "$@"')
        self.enterContext(mock.patch.dict(util._HOST_FOUND, clear=True))
        env = {"PATH": self.app_bin + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"), "KIWI_TEST_LOG": self.log,
               "HOST_BIN": self.host_bin, "FLATPAK_ID": APP, "XDG_RUNTIME_DIR": self.run_dir, "HOME": self.tmp}
        real = util.which

        def in_sandbox(name):       # the computer's programs are not in it (this machine's own of that name neither)
            if os.path.isfile(os.path.join(self.host_bin, name)) or name.startswith("kiwi-made-up"):
                return None
            return real(name)
        for p in (mock.patch.object(util, "FLATPAK_INFO", self.info), mock.patch.dict(os.environ, env),
                  mock.patch.object(util, "which", in_sandbox)):
            p.start()
            self.addCleanup(p.stop)

    def tool(self, name, body, where=None):
        path = os.path.join(where or self.host_bin, name)
        with open(path, "w") as f:
            f.write(body if body.startswith("#!") else '#!/bin/sh\necho "%s $*" >> "$KIWI_TEST_LOG"\n%s\n' % (name, body))
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def calls(self):
        with open(self.log) as f:
            return f.read().splitlines()

    def network(self):
        data, _made = setup.make(answers(("papaya", "cloud")), self.tmp)
        path = os.path.join(self.tmp, "fleet.yaml")
        setup.write(path, data)
        return path


class Helpers(Sandbox):
    def test_known_by_the_file_flatpak_puts_into_its_sandbox(self):
        self.assertTrue(util.in_flatpak())
        with mock.patch.object(util, "FLATPAK_INFO", self.info + ".none"):
            self.assertFalse(util.in_flatpak())
            self.assertEqual(util.on_host(["nmcli", "general"]), ["nmcli", "general"])
            self.assertEqual(util.as_root(["sh"]), ["sudo", "sh"])

    def test_commands_for_this_computer_run_on_it(self):
        self.assertEqual(util.on_host(["nmcli", "general"]), ["flatpak-spawn", "--host", "--watch-bus", "nmcli", "general"])
        self.assertEqual(util.as_root(["sh"]), ["flatpak-spawn", "--host", "--watch-bus", "pkexec", "sh"])
        self.assertEqual(util.self_command(), ["flatpak", "run", "--command=kiwi-server", APP])
        self.assertEqual(util.user_units(), os.path.join(self.tmp, ".config", "systemd", "user"))
        self.assertEqual(util.ram_dir(), os.path.join(self.run_dir, "app", APP))
        self.tool("nmcli", "true")
        self.assertEqual(util.host_which("nmcli"), os.path.join(self.host_bin, "nmcli"))
        self.assertIsNone(util.host_which("kiwi-no-such-program"))


class ConnectThisComputer(Sandbox):
    """Connect this controller: the computer's nmcli, the WireGuard file where it reads it."""

    def test_the_vpn_is_set_up_by_the_computers_nmcli(self):
        seen = os.path.join(self.tmp, "seen.conf")
        self.tool("nmcli", """case "$*" in
    "-t -f RUNNING general") echo running ;;
    "connection import type wireguard file "*) cp "$6" %s ;;
esac""" % seen)
        conf = os.path.join(self.tmp, "laptop.conf")
        with open(conf, "w") as f:
            f.write("[Interface]\nPrivateKey = made-up\n")
        self.assertTrue(connect.have_networkmanager())
        self.assertEqual(connect.up(conf, "home", names=["cloud.example.org"]), "kiwi-home")
        self.assertTrue(connect.down("home"))
        with open(seen) as f:
            self.assertIn("PrivateKey = made-up", f.read())         # nmcli on the computer read the file
        nm = [c for c in self.calls() if c.startswith("nmcli ")]
        made = [c for c in nm if c.startswith("nmcli connection import type wireguard file ")]
        self.assertTrue(made and made[0].split()[-1].startswith(os.path.join(self.run_dir, "app", APP, "kiwi-connect-")), made)
        self.assertIn("nmcli connection modify kiwi-home ipv4.dns-search ~home,~cloud.example.org ipv4.never-default yes "
                      "ipv6.method disabled connection.autoconnect yes", nm)
        self.assertIn("nmcli connection up kiwi-home", nm)
        self.assertEqual(nm[-1], "nmcli connection delete kiwi-home")
        spawned = [c for c in self.calls() if c.startswith("flatpak-spawn")]
        self.assertTrue(spawned and all(c.startswith("flatpak-spawn --host --watch-bus ") for c in spawned))
        self.assertFalse([f for f in os.listdir(os.path.join(self.run_dir, "app", APP)) if f.startswith("kiwi-connect-")])

    def test_browsers_trust_the_network_by_the_computers_certutil(self):
        self.tool("certutil", "true")
        nss = os.path.join(self.tmp, ".pki", "nssdb")
        os.makedirs(nss)
        open(os.path.join(nss, "cert9.db"), "w").close()
        ca = os.path.join(self.tmp, "kiwiCA.pem")
        with open(ca, "w") as f:
            f.write("-----BEGIN CERTIFICATE-----\n")
        took, why = connect.trust(ca, "home", toolchain.Toolchain(), home=self.tmp)
        self.assertEqual((took, why), ([nss], ""))
        cu = [c for c in self.calls() if c.startswith("certutil ")]
        self.assertEqual(len(cu), 1)
        self.assertIn("-d sql:%s -A -t C,, -n Kiwi network (home) -i %s/kiwi-ca-" % (nss, os.path.join(self.run_dir, "app", APP)), cu[0])


    def test_the_browsers_of_other_flatpaks_are_found_on_the_computer(self):
        # Flatpak hides other apps' ~/.var/app from this one, the whole home notwithstanding: Firefox's Flatpak store
        # is found by asking the computer, as the installed app finds it
        profile = os.path.join(self.tmp, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox", "abc.default")
        os.makedirs(profile)
        open(os.path.join(profile, "cert9.db"), "w").close()
        real_glob = connect.glob.glob
        with mock.patch.object(connect.glob, "glob", lambda p: [] if "/.var/app/" in p else real_glob(p)):
            self.assertEqual(connect.browser_stores(self.tmp), [profile])
        self.assertTrue([c for c in self.calls() if c.startswith("flatpak-spawn --host --watch-bus sh -c ")])

    def test_the_command_for_all_programs_is_the_computers(self):
        # the runtime's /etc says nothing of the computer's: a Fedora-like computer has update-ca-trust
        computer = lambda name: shutil.which(name, path=self.host_bin)        # (this test machine's own are not it)
        with mock.patch.object(util, "host_which", computer):
            self.assertIn("update-ca-certificates", connect.system_trust_command("/c/ca.pem", "home.example"))
            self.tool("update-ca-trust", "true")
            self.assertEqual(connect.system_trust_command("/c/ca.pem", "home.example"), "sudo trust anchor --store /c/ca.pem")


class KiwiAgentHere(Sandbox):
    """Kiwi Agent and its kill switch onto this computer: the control node's script, as root through pkexec."""

    def test_the_agent_script_runs_as_root_through_pkexec(self):
        own_network(self)
        path = self.network()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["desktop", "add", path, "laptop"]) or 0, 0)
        ran = os.path.join(self.tmp, "ran")
        out = io.StringIO()
        with mock.patch("kiwiserver.controlsync.remote_of", lambda d: "https://control.home"), \
                mock.patch("kiwiserver.controlsync.client_script_api", lambda d, n: "echo agent-for-%s > %s\n" % (n, ran)), \
                mock.patch.object(cli.agentmod, "url", lambda f, ms: "https://control.home"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.cmd_client(cli.build_parser().parse_args(["desktop", "install", path, "laptop", "--here"]))
        with open(ran) as f:
            self.assertEqual(f.read(), "agent-for-laptop\n")
        self.assertIn("flatpak-spawn --host --watch-bus pkexec sh", self.calls())
        self.assertIn("pkexec sh", self.calls())
        self.assertIn("laptop's kiwi-client-agent reports to https://control.home", out.getvalue())


class BuildTools(Sandbox):
    """The build tools: those of install media in the Flatpak itself; the rest the computer's, or in the toolchain
    image with the computer's podman."""

    def test_its_own_tools_then_the_computers(self):
        self.tool("butane", "true", where=self.app_bin)
        self.tool("certutil", "true")
        tc = toolchain.Toolchain()
        self.assertEqual(tc.how("butane"), ("native", ""))
        self.assertEqual(tc.argv_for(["butane", "--strict"]), ["butane", "--strict"])
        self.assertEqual(tc.how("certutil"), ("host", ""))
        self.assertEqual(tc.argv_for(["certutil", "-L"]), ["flatpak-spawn", "--host", "--watch-bus", "certutil", "-L"])

    def test_the_toolchain_image_with_the_computers_podman(self):
        self.tool("podman", 'case $1 in image) exit 0 ;; build) test -f "$5" || exit 3 ;; esac')
        tc = toolchain.Toolchain()
        self.assertEqual(tc.runtime(), "podman")
        self.assertEqual(tc.how("kiwi-made-up-tool"), ("container", ""))
        argv = tc.argv_for(["kiwi-made-up-tool", "-version"], mounts=[self.tmp])
        self.assertEqual(argv[:5], ["flatpak-spawn", "--host", "--watch-bus", "podman", "run"])
        self.assertEqual(argv[-3:], [toolchain.IMAGE, "kiwi-made-up-tool", "-version"])
        # its build: the Dockerfile copied where the computer's podman sees it (the app's /app it does not)
        app = os.path.join(self.tmp, "app-share", "container")
        os.makedirs(app)
        with open(os.path.join(app, "Dockerfile"), "w") as f:
            f.write("FROM scratch\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            tc.build_image(app)
        built = [c for c in self.calls() if c.startswith("podman build")][0].split()
        self.assertTrue(built[5].startswith(os.path.join(self.tmp, "kiwi-toolchain-")), built)
        self.assertFalse(os.path.exists(built[6]))         # and the copy is gone again


    def test_an_age_in_a_container_runs_in_the_computers_podman(self):
        self.assertEqual(store._box("age", "podman", "img")[:5], ["flatpak-spawn", "--host", "--watch-bus", "podman", "run"])


class OperatorTang(Sandbox):
    def test_the_operators_tang_server_runs_in_the_computers_podman(self):
        calls = []

        def run(argv, capture_output=True):
            calls.append(argv)
            if "tang-show-keys" in argv:
                return mock.Mock(returncode=0, stdout=b"OPTHUMB\n", stderr=b"")
            return mock.Mock(returncode=0, stdout=b'{"payload":"op"}\n' if "curl" in argv else b"", stderr=b"")
        fleet = mock.Mock(resolve_path=lambda p: os.path.join(self.tmp, p))
        ring = unlock.OperatorRing(fleet, run=run)
        with mock.patch.object(unlock.remote, "free_port", lambda: 5555), \
                mock.patch.object(unlock.remote, "_answers", lambda a, p=22, timeout=2: True), \
                mock.patch.object(unlock.atexit, "register"):
            self.assertEqual(ring.start(), 5555)
        self.assertEqual(ring.thumbprint(), "OPTHUMB")
        ring.stop()
        prefix = ["flatpak-spawn", "--host", "--watch-bus", "podman"]
        self.assertTrue(calls and all(c[:4] == prefix for c in calls), calls)
        started = [c for c in calls if "-d" in c][0]
        self.assertEqual(started[4:9], ["run", "-d", "--name", "kiwi-tang-operator-5555", "-p"])
        self.assertIn("127.0.0.1:5555:7500", started)


class StoreClosesItself(Sandbox):
    """The secret store closes with the screen lock and after its time: the computer's systemd, which starts the
    Flatpak; the open store where every start of the app and the computer find it."""

    def test_the_open_store_lies_in_the_apps_folder_in_memory(self):
        st = store.Store(os.path.join(self.tmp, "net"))
        with mock.patch.object(store.Store, "store_id", lambda s: "abc"), mock.patch.dict(os.environ, {"KIWI_STORE_RAM": ""}):
            self.assertEqual(st._home_runtime(), os.path.join(self.run_dir, "app", APP, "kiwi-server-abc"))
            os.makedirs(st._home_runtime())
            with open(os.path.join(st._home_runtime(), "fleet-dir"), "w") as f:
                f.write(os.path.join(self.tmp, "net") + "\n")
        self.assertEqual(store.open_stores(), [os.path.join(self.tmp, "net")])
        self.assertEqual(store._cached_key("abc"), os.path.join(self.run_dir, "app", APP, "kiwi-server-abc", "this-key"))

    def test_the_screen_watcher_is_a_unit_of_the_computer(self):
        self.tool("systemctl", "true")
        calls = []
        self.assertTrue(store.screen_watcher(True, runner=lambda argv, **kw: calls.append(argv) or mock.Mock(returncode=0)))
        with open(os.path.join(self.tmp, ".config", "systemd", "user", store.SCREEN_UNIT)) as f:
            self.assertIn("ExecStart=flatpak run --command=kiwi-server %s secrets screen-watch -" % APP, f.read())
        self.assertEqual(calls[-1], util.on_host(["systemctl", "--user", "enable", "--now", store.SCREEN_UNIT]))
        # and it watches the computer's own session bus
        with mock.patch.object(store.subprocess, "Popen") as popen:
            popen.return_value.stdout = iter(())
            store.watch_screen(on_lock=list)
        self.assertEqual(popen.call_args[0][0][:5], ["flatpak-spawn", "--host", "--watch-bus", "dbus-monitor", "--session"])

    def test_the_store_closes_after_its_time_by_the_computers_timer(self):
        self.tool("systemctl", "true")
        self.tool("systemd-run", "true")
        st = mock.Mock(store_id=lambda: "abc", _locks_at_file=lambda: os.path.join(self.tmp, "locks-at"))
        fleet = os.path.join(self.tmp, "net", "fleet.yaml")
        self.assertTrue(store.schedule_lock(st, fleet, "30m"))
        self.assertIn("systemd-run --user --quiet --unit kiwi-lock-abc --on-active 30m flatpak run --command=kiwi-server %s "
                      "secrets lock %s" % (APP, fleet), self.calls())
        self.assertTrue(store.schedule_lock(st, fleet, "15m"))
        calls = self.calls()
        self.assertLess(calls.index("systemd-run --user --quiet --unit kiwi-lock-abc-next --on-active 15m flatpak run --command=kiwi-server %s "
                                    "secrets lock %s" % (APP, fleet)), calls.index("systemctl --user stop kiwi-lock-abc.timer"))

    def test_the_prune_timer_starts_the_flatpak(self):
        calls = []
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            backup.prune_timer("/home/a/net/fleet.yaml", "week", systemctl=lambda *a: calls.append(a) or mock.Mock(returncode=0))
        unit = backup._prune_unit("/home/a/net/fleet.yaml")
        with open(os.path.join(self.tmp, ".config", "systemd", "user", unit + ".service")) as f:
            self.assertIn("ExecStart=flatpak run --command=kiwi-server %s prune /home/a/net/fleet.yaml" % APP, f.read())
        with mock.patch.object(backup.subprocess, "run") as run:
            backup._systemctl_user("daemon-reload")
        self.assertEqual(run.call_args[0][0], util.on_host(["systemctl", "--user", "daemon-reload"]))


class UnitFiles(Sandbox):
    """What the computer's systemd starts: the folder's name as it is, on its line (systemd reads %, $, quotes and
    backslashes itself: the quoting proven with systemd 257 in the test VM, 26 Dec 2026)."""
    ODD = "/srv/net\nDescription=two\n%h $USER 'a' \\b/fleet.yaml"
    QUOTED = '"/srv/net\\x0aDescription=two\\x0a%%h $$USER \'a\' \\\\b/fleet.yaml"'

    def unit(self, name):
        with open(os.path.join(self.tmp, ".config", "systemd", "user", name)) as f:
            return f.read().splitlines()

    def test_a_folder_name_stays_one_argument_on_one_line(self):
        ok = mock.Mock(returncode=0)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            backup.prune_timer(self.ODD, "week", systemctl=lambda *a: ok)
            ram.watch_timer(self.ODD, True, systemctl=lambda *a: ok)
        me = "flatpak run --command=kiwi-server %s" % APP
        for name, command in ((backup._prune_unit(self.ODD), "%s prune %s" % (me, self.QUOTED)),
                              (ram._unit(self.ODD), "%s watch %s --once" % (me, self.QUOTED))):
            for ext in (".service", ".timer"):
                lines = self.unit(name + ext)
                self.assertFalse([x for x in lines if x.startswith(("Description=two", "%h"))], lines)
                self.assertIn("%%h", [x for x in lines if x.startswith("Description=")][0])
            self.assertIn("ExecStart=" + command, self.unit(name + ".service"))

    def test_plain_words_stay_plain(self):
        self.assertEqual(util.unit_command(["/usr/bin/kiwi-server", "prune", "/home/a/net/fleet.yaml"]),
                         "/usr/bin/kiwi-server prune /home/a/net/fleet.yaml")
        self.assertEqual(util.unit_command(["a b", 'say "x"', "50%", "$HOME", "\\", "t\tab"]),
                         '"a b" "say \\"x\\"" "50%%" "$$HOME" "\\\\" "t\\x09ab"')

    def test_a_screen_watcher_of_the_other_app_is_restarted(self):
        # the installed app's watcher runs; the Flatpak writes its own unit: the running watcher takes the new command
        self.tool("systemctl", "true")
        calls = []
        runner = lambda argv, **kw: calls.append(argv[3:]) or mock.Mock(returncode=0)
        d = os.path.join(self.tmp, ".config", "systemd", "user")
        os.makedirs(d)
        with open(os.path.join(d, store.SCREEN_UNIT), "w") as f:
            f.write("[Service]\nExecStart=/usr/bin/kiwi-server secrets screen-watch -\n")
        self.assertTrue(store.screen_watcher(True, runner=runner))
        self.assertEqual(calls[-1], ["systemctl", "--user", "restart", store.SCREEN_UNIT])
        calls.clear()
        self.assertTrue(store.screen_watcher(True, runner=runner))         # the same unit again: left running
        self.assertEqual(calls, [["systemctl", "--user", "enable", "--now", store.SCREEN_UNIT]])


class Drives:
    """A stand-in for UDisks2: a USB stick (sdb, a mounted partition on it), the computer's own disk (nvme0n1)."""

    B = "/org/freedesktop/UDisks2/block_devices/"
    D = "/org/freedesktop/UDisks2/drives/"

    def __init__(self, target, size=64 * 2 ** 20):
        B, D = self.B, self.D
        self.target, self.unmounted, self.opened = target, [], []
        self.tree = {
            B + "sdb": {stick.BLOCK: {"Device": b"/dev/sdb\0", "PreferredDevice": b"/dev/sdb\0", "Drive": D + "stick",
                                      "Symlinks": [b"/dev/disk/by-id/usb-Made_Up_Stick_0001-0:0\0",
                                                   b"/dev/disk/by-path/pci-0000:00:14.0-usb-0:1:1.0-scsi-0:0:0:0\0"],
                                      "Size": size, "HintSystem": False}},
            B + "sdb1": {stick.BLOCK: {"Device": b"/dev/sdb1\0", "Drive": D + "stick", "Size": size, "IdType": "vfat",
                                       "IdUsage": "filesystem", "IdLabel": "STICK"},
                         stick.PART: {"Table": B + "sdb"}, stick.FS: {"MountPoints": [b"/run/media/a/STICK\0"]}},
            D + "stick": {stick.DRIVE: {"ConnectionBus": "usb", "Removable": True, "TimeDetected": 1000, "TimeMediaDetected": 1000}},
            B + "nvme0n1": {stick.BLOCK: {"Device": b"/dev/nvme0n1\0", "Drive": D + "disk", "Size": 2 ** 40,
                                          "HintSystem": True}},
            D + "disk": {stick.DRIVE: {"ConnectionBus": "", "Removable": False}},
        }

    def objects(self):
        return self.tree

    def another_stick(self, **drive):
        """The stick pulled, another drive plugged in under its name (/dev/sdb)."""
        self.tree[self.B + "sdb"][stick.BLOCK].update(Drive=self.D + "other", Symlinks=[b"/dev/disk/by-id/usb-Other_9-0:0\0"])
        self.tree[self.D + "other"] = {stick.DRIVE: dict({"ConnectionBus": "usb", "Removable": False}, **drive)}

    def unmount(self, path):
        self.unmounted.append(path)

    def open_for_writing(self, path):
        self.opened.append(path)
        if getattr(self, "at_the_dialog", None):
            self.at_the_dialog()
        return os.open(self.target, os.O_WRONLY)


class WriteAStick(unittest.TestCase):
    """A USB stick written through UDisks2 (polkit asks there), in place of sudo dd."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kiwi-stick-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.image = os.path.join(self.tmp, "papaya.iso")
        with open(self.image, "wb") as f:
            f.write(os.urandom(9 * 2 ** 20 + 7))
        self.target = os.path.join(self.tmp, "stick")
        self.disk = {"name": "sdb", "type": "disk", "children": [{"name": "sdb1", "type": "part"}]}
        self.enterContext(mock.patch.object(card, "here", lambda: (json.dumps({"blockdevices": [self.disk]}), {})))
        open(self.target, "wb").close()

    def test_the_image_is_written_whole_after_its_partitions_are_unmounted(self):
        bus, said = Drives(self.target), []
        self.assertEqual(stick.write(self.image, "/dev/sdb", bus=bus, progress=lambda d, t: said.append(d * 100 // t)),
                         9 * 2 ** 20 + 7)
        with open(self.image, "rb") as a, open(self.target, "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(bus.unmounted, ["/org/freedesktop/UDisks2/block_devices/sdb1"])
        self.assertEqual(bus.opened, ["/org/freedesktop/UDisks2/block_devices/sdb"])
        self.assertEqual(said[-1], 100)

    def test_a_stick_gets_only_the_image_that_was_checked(self):
        from kiwiserver import config, install
        h = config.Fleet(os.path.join(self.tmp, "fleet.yaml"), {"hosts": {"papaya": {"target": "ucore", "disk": "auto"}}}).hosts["papaya"]
        util.write_text(self.image + ".id", "fresh")
        util.write_text(self.image, "iso")
        install.made(h, self.image)
        bus = Drives(self.target)
        util.write_text(self.image, "bad")
        with self.assertRaises(util.KiwiError):
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual((bus.unmounted, bus.opened), ([], []))
        install.made(h, self.image)
        bus.at_the_dialog = lambda: util.write_text(self.image, "new")
        stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual(util.read_text(self.target), "bad")

    def test_a_disk_image_is_checked_before_the_stick_is_touched(self):
        for end in (".img", ".img.xz"):
            path = os.path.join(self.tmp, "board" + end)
            util.write_text(path, "image")
            digest = util.sha256_file(path)
            bus = Drives(self.target)
            for recorded, given in (("0" * 64, None), ("", None), ("bad", digest), (digest, "0" * 64), ("0" * 64, digest)):
                util.write_text(path + ".sha256", recorded + "\n")
                with self.subTest(end=end, recorded=recorded, given=given), self.assertRaises(util.KiwiError):
                    with stick._source(path, given):
                        pass
            util.write_text(path + ".sha256", digest + "\n")
            util.write_text(path, "other")
            with self.assertRaises(util.KiwiError):
                stick.write(path, "/dev/sdb", bus=bus)
            self.assertEqual((bus.unmounted, bus.opened), ([], []))
            util.write_text(path, "image")
            stick.write(path, "/dev/sdb", bus=bus)
            self.assertEqual(util.read_text(self.target), "image")
            os.unlink(path + ".sha256")
            with stick._source(path) as src:
                self.assertEqual(src.read(), b"image")

    def test_the_terminal_keeps_the_file_it_asked_about(self):
        bus = Drives(self.target)
        util.write_text(self.image, "asked")

        def answer(_question):
            util.write_text(self.image, "other")
            return "sdb"
        with mock.patch.object(stick, "usb_sticks", return_value=[]), mock.patch.object(stick, "Bus", return_value=bus), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch("builtins.input", answer):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
        self.assertEqual(util.read_text(self.target), "asked")

    def test_media_changed_in_place_while_the_question_stands(self):
        """The same open file with other bytes of the same length: what its sum was asked for is not what would be written."""
        import hashlib
        bus = Drives(self.target)
        util.write_text(self.image, "asked")

        def answer(_question):
            with open(self.image, "r+") as f:
                f.write("other")
            return "sdb"
        with mock.patch.object(stick, "usb_sticks", return_value=[]), mock.patch.object(stick, "Bus", return_value=bus), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), mock.patch("builtins.input", answer), self.assertRaises(util.KiwiError):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb", "--sha256", hashlib.sha256(b"asked").hexdigest()]))
        self.assertEqual((bus.unmounted, bus.opened), ([], []))

    def test_a_larger_replacement_is_caught_before_unmounting(self):
        bus = Drives(self.target, size=32)
        util.write_text(self.image, "fits")
        source = stick._source

        def larger(*args, **kw):
            util.write_text(self.image, "x" * 64)
            return source(*args, **kw)
        with mock.patch.object(stick, "_source", larger), self.assertRaises(util.KiwiError):
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual((bus.unmounted, bus.opened), ([], []))


    def test_only_a_whole_usb_stick_that_holds_it(self):
        for device, why in (("/dev/nvme0n1", "/dev/nvme0n1 is not a USB stick"), ("/dev/sdb1", "/dev/sdb1 is a partition"),
                            ("/dev/sdz", "/dev/sdz: no such drive")):
            bus = Drives(self.target)
            with self.assertRaises(util.KiwiError) as e:
                stick.write(self.image, device, bus=bus)
            self.assertIn(why, str(e.exception))
            self.assertEqual(bus.opened, [])
        with self.assertRaises(util.KiwiError) as e:
            stick.write(self.image, "/dev/sdb", bus=Drives(self.target, size=2 ** 20))
        self.assertIn("/dev/sdb holds 1 MB, the file has 9 MB", str(e.exception))

    def test_never_a_drive_the_computer_runs_from(self):
        for mount in (b"/\0", b"/var/home\0", b"/boot/efi\0"):
            bus = Drives(self.target)
            bus.tree[Drives.B + "sdb1"][stick.FS]["MountPoints"] = [mount]
            with self.assertRaises(util.KiwiError) as e:
                stick.write(self.image, "/dev/sdb", bus=bus)
            self.assertIn("/dev/sdb holds this computer's system (%s)" % mount.rstrip(b"\0").decode(), str(e.exception))
            self.assertEqual((bus.unmounted, bus.opened), ([], []))
        bus = Drives(self.target)
        bus.tree[Drives.B + "sdb2"] = {stick.BLOCK: {"Device": b"/dev/sdb2\0", "Drive": Drives.D + "stick"},
                                       stick.PART: {}, stick.SWAP: {"Active": True}}
        with self.assertRaises(util.KiwiError):
            stick.write(self.image, "/dev/sdb", bus=bus)
        bus = Drives(self.target)                                     # a drive the system marks as its own
        bus.tree[Drives.B + "sdb"][stick.BLOCK]["HintSystem"] = True
        with self.assertRaises(util.KiwiError):
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual(bus.opened, [])

    def test_close_volumes_and_unmount_manual_mounts_first(self):
        for kind, why in (("crypt", "Close the LUKS"), ("lvm", "Deactivate the LVM"), ("raid1", "Stop the RAID"),
                          ("swap", "Turn off swap"), ("mount", "Unmount /mnt/backup"), ("fstab", "Unmount /media/backup")):
            bus = Drives(self.target)
            part = self.disk["children"][0]
            part["children"] = []
            if kind == "swap":
                bus.tree[Drives.B + "sdb1"][stick.SWAP] = {"Active": True}
            elif kind in ("mount", "fstab"):
                bus.tree[Drives.B + "sdb1"][stick.FS]["MountPoints"].append(b"/mnt/backup" if kind == "mount" else b"/media/backup")
            else:
                part["children"] = [{"name": "volume", "type": kind}]
            with self.subTest(kind=kind), self.assertRaisesRegex(util.KiwiError, why):
                stick.write(self.image, "/dev/sdb", bus=bus)
            self.assertEqual((bus.unmounted, bus.opened), ([], []))

    def test_a_volume_opened_at_the_dialog_stops_the_write(self):
        bus = Drives(self.target)
        bus.at_the_dialog = lambda: self.disk.update(children=[{"name": "private", "type": "crypt"}])
        with self.assertRaisesRegex(util.KiwiError, "Close the LUKS"):
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual(os.path.getsize(self.target), 0)

    def test_a_new_mount_before_unmounting_is_left_alone(self):
        bus = Drives(self.target)
        first = bus.objects
        def remounted():
            bus.tree[Drives.B + "sdb1"][stick.FS]["MountPoints"] = [b"/mnt/backup"]
            return first()
        # Change the mount only on the second look.
        calls = iter((first, remounted))
        bus.objects = lambda: next(calls)()
        with self.assertRaisesRegex(util.KiwiError, "Unmount /mnt/backup"):
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertEqual((bus.unmounted, bus.opened), ([], []))

    def test_an_empty_or_shrunk_file_is_no_written_stick(self):
        empty = os.path.join(self.tmp, "empty.iso")
        open(empty, "wb").close()
        bus = Drives(self.target)
        with self.assertRaises(util.KiwiError) as e:
            stick.write(empty, "/dev/sdb", bus=bus)
        self.assertIn("empty.iso is empty", str(e.exception))
        self.assertEqual(bus.opened, [])
        before = os.path.getsize(self.image)
        os.truncate(self.image, before + 2 ** 20)
        bus.at_the_dialog = lambda: os.truncate(self.image, before)
        with self.assertRaises(util.KiwiError) as e:
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertIn("changed while it was written (9 of 10 MB)", str(e.exception))

    def test_the_drive_asked_about_is_the_drive_written(self):
        # asked about /dev/sdb, then that stick pulled and another drive plugged in as /dev/sdb before the answer
        bus = Drives(self.target)
        out = io.StringIO()

        def answer(_question):
            bus.another_stick()
            return "sdb"
        with mock.patch.object(stick, "usb_sticks", lambda: [("/dev/sdb", "16G Made Up Stick")]), \
                mock.patch.object(stick, "Bus", lambda: bus), mock.patch.object(sys.stdin, "isatty", lambda: True), \
                mock.patch("builtins.input", answer), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            with self.assertRaises(util.KiwiError) as e:
                cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
        self.assertIn("another drive now than the one asked about", str(e.exception))
        self.assertEqual(bus.opened, [])
        # the app: the stick by its own name, which the drive after it under /dev/sdb does not have
        bus = Drives(self.target)
        stable = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"][0]
        self.assertEqual(stable, "/dev/disk/by-id/usb-Made_Up_Stick_0001-0:0")
        bus.another_stick(Removable=True)
        with self.assertRaises(util.KiwiError) as e:
            stick.write(self.image, stable, bus=bus)
        self.assertIn("no such drive", str(e.exception))
        self.assertEqual(bus.opened, [])

    def test_a_stick_changed_at_the_password_dialog_is_not_written(self):
        # changed while polkit's dialog asked for the password: UDisks2 opens the device under that name then
        bus = Drives(self.target)
        bus.at_the_dialog = bus.another_stick
        with self.assertRaises(util.KiwiError) as e:
            stick.write(self.image, "/dev/sdb", bus=bus)
        self.assertIn("another drive now than the one asked about", str(e.exception))
        self.assertEqual(os.path.getsize(self.target), 0)

    def test_the_app_writes_only_the_stick_its_question_was_about(self):
        """One of the same make and size without a serial number, plugged in under the same name while the app asked: UDisks2 has the
        same names for both, only since when it is there differs."""
        bus = Drives(self.target)
        bus.tree[Drives.B + "sdb"][stick.BLOCK]["Symlinks"] = []
        name, _fixed, drive, on = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"]
        self.assertEqual(on, ["STICK (vfat)"])
        args = cli.build_parser().parse_args(["stick", self.image, name, "--erase", "--drive", drive])
        with mock.patch.object(stick, "usb_sticks", return_value=[]), mock.patch.object(stick, "Bus", return_value=bus), \
                contextlib.redirect_stderr(io.StringIO()):
            for when in ("TimeDetected", "TimeMediaDetected"):          # (another card in the same reader)
                bus.tree[Drives.D + "stick"][stick.DRIVE][when] = 2000
                with self.assertRaises(util.KiwiError) as e:
                    cli.cmd_stick(args)
                self.assertIn("another drive now than the one asked about", str(e.exception))
                self.assertEqual((bus.unmounted, bus.opened), ([], []))
                bus.tree[Drives.D + "stick"][stick.DRIVE][when] = 1000
            cli.cmd_stick(args)
        self.assertEqual(os.path.getsize(self.target), os.path.getsize(self.image))

    def test_the_app_offers_the_media_of_the_machines_system_now(self):
        # an ISO left from before the machine became a board: the board's image is the one to write
        out = os.path.join(self.tmp, "output", "papaya")
        os.makedirs(out)
        for ext in (".iso", ".img"):
            open(os.path.join(out, "papaya" + ext), "w").close()
        media_file = window_part("media_file", {"os": os, "systems": targets})
        win = mock.Mock(doc=mock.Mock(dir=self.tmp, get=lambda h, path: "armbian" if h == "papaya" else None))
        self.assertEqual(media_file(win, "papaya"), os.path.join(out, "papaya.img"))
        win.doc.get = lambda h, path: None
        self.assertEqual(media_file(win, "papaya"), os.path.join(out, "papaya.iso"))

    def test_sticks_not_listed_are_not_no_sticks(self):
        with mock.patch.object(stick.subprocess, "run", side_effect=OSError("no lsblk")):
            self.assertIsNone(stick.usb_sticks())
        with mock.patch.object(stick.subprocess, "run", return_value=mock.Mock(returncode=1, stdout="")):
            self.assertIsNone(stick.usb_sticks())
        with mock.patch.object(stick.subprocess, "run", return_value=mock.Mock(returncode=0, stdout="")):
            self.assertEqual(stick.usb_sticks(), [])
        out = io.StringIO()
        with mock.patch.object(stick, "usb_sticks", lambda: None), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image]))
        self.assertIn("the USB sticks could not be listed", out.getvalue())
        self.assertNotIn("no USB stick is plugged in", out.getvalue())

    def test_a_drive_that_is_not_removable_is_named_in_the_question(self):
        # a USB disk stays writable; the question says its size and model
        bus = Drives(self.target)
        bus.tree[Drives.D + "stick"][stick.DRIVE].update(Removable=False, Vendor="Made Up", Model="Portable SSD")
        bus.tree[Drives.B + "sdb"][stick.BLOCK]["Size"] = 500 * 10 ** 9
        self.assertEqual(stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"][:2],
                         ("/dev/disk/by-id/usb-Made_Up_Stick_0001-0:0", "500 GB Made Up Portable SSD"))
        out, asked = io.StringIO(), []
        with mock.patch.object(stick, "usb_sticks", lambda: [("/dev/sdb", "465.8G Portable SSD")]), \
                mock.patch.object(stick, "Bus", lambda: bus), mock.patch.object(sys.stdin, "isatty", lambda: True), \
                mock.patch("builtins.input", lambda q: asked.append(q) or "y"), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
        self.assertIn("/dev/sdb is not removable: 500 GB Made Up Portable SSD", out.getvalue())
        # something on it: a "y" is not its name
        self.assertEqual(asked, ["Write papaya.iso to /dev/sdb (465.8G Portable SSD)? EVERYTHING ON IT IS ERASED. Type its name, sdb: "])
        self.assertIn("/dev/sdb is not empty: STICK (vfat)", out.getvalue())
        self.assertIn("papaya.iso has no checksum here", out.getvalue())
        self.assertIn("nothing written", out.getvalue())
        self.assertEqual(bus.opened, [])
        # a stick the system calls removable: no such line
        self.assertEqual(stick.about(["/dev/sdb"], bus=Drives(self.target))["/dev/sdb"][1], "")
        # an empty one, also with an empty partition table: asked as before, no name typed
        empty = Drives(self.target)
        del empty.tree[Drives.B + "sdb1"], self.disk["children"]
        self.assertEqual(stick.about(["/dev/sdb"], bus=empty)["/dev/sdb"][3], [])
        with mock.patch.object(stick, "usb_sticks", lambda: []), mock.patch.object(stick, "Bus", lambda: empty), \
                mock.patch.object(sys.stdin, "isatty", lambda: True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                mock.patch("builtins.input", lambda q: asked.append(q) or "y"):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
        self.assertTrue(asked[-1].endswith("EVERYTHING ON IT IS ERASED. [y/N]: "), asked[-1])
        self.assertEqual(empty.opened, [Drives.B + "sdb"])
        # a file system on the whole of it, without partitions, is something on it too
        empty.tree[Drives.B + "sdb"][stick.BLOCK].update(IdUsage="filesystem", IdType="ext4", IdLabel="")
        self.assertEqual(stick.about(["/dev/sdb"], bus=empty)["/dev/sdb"][3], ["sdb (ext4)"])
        # a kind without a use said, one nobody knows that is mounted, a part of the drive outside its partition table
        whole = empty.tree[Drives.B + "sdb"]
        whole[stick.BLOCK].update(IdUsage="", IdType="zfs_member")
        self.assertEqual(stick.about(["/dev/sdb"], bus=empty)["/dev/sdb"][3], ["sdb (zfs_member)"])
        whole[stick.BLOCK].update(IdType="")
        whole[stick.FS] = {"MountPoints": [b"/run/media/a/x\0"]}
        self.assertEqual(stick.about(["/dev/sdb"], bus=empty)["/dev/sdb"][3], ["sdb (no file system)"])
        del whole[stick.FS]
        empty.tree[Drives.B + "sdb2"] = {stick.BLOCK: {"Device": b"/dev/sdb2\0", "Drive": Drives.D + "stick", "IdType": "crypto_LUKS"}}
        self.assertEqual(stick.about(["/dev/sdb"], bus=empty)["/dev/sdb"][3], ["sdb2 (crypto_LUKS)"])

    def test_an_empty_disk_that_is_not_removable_wants_its_name_too(self):
        # what is on it may be something nobody can read: an encrypted disk without a header
        bus, asked, out = Drives(self.target), [], io.StringIO()
        del bus.tree[Drives.B + "sdb1"], self.disk["children"]
        bus.tree[Drives.D + "stick"][stick.DRIVE].update(Removable=False, Vendor="Made Up", Model="Portable SSD")
        with mock.patch.object(stick, "usb_sticks", lambda: []), mock.patch.object(stick, "Bus", lambda: bus), \
                mock.patch.object(sys.stdin, "isatty", lambda: True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            for said in ("y", "sdb"):
                with mock.patch("builtins.input", lambda q: asked.append(q) or said):
                    cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
                self.assertEqual(bus.opened, [Drives.B + "sdb"] if said == "sdb" else [])
        self.assertTrue(asked[0].endswith("Type its name, sdb: "), asked[0])
        self.assertNotIn("is not empty", out.getvalue())

    def test_a_drive_that_was_empty_when_asked_about_is_not_written_with_something_on_it(self):
        # its partitions were not known yet when the question was asked, or somebody made some meanwhile
        bus, there = Drives(self.target), self.disk.pop("children")
        part = bus.tree.pop(Drives.B + "sdb1")
        name, _fixed, drive, on = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"]
        self.assertEqual(on, [])
        for later in (False, True):         # before it is opened, and while the password is typed
            def came():
                bus.tree[Drives.B + "sdb1"] = part
            bus.tree.pop(Drives.B + "sdb1", None)
            if later:
                bus.at_the_dialog = came
            else:
                came()
            with self.assertRaises(util.KiwiError) as e:
                stick.write(self.image, name, bus=bus, drive=drive)
            self.assertIn("or what is on it", str(e.exception))
            self.assertEqual((bus.unmounted, os.path.getsize(self.target)), ([], 0))
        # lsblk alone finds them
        bus.tree.pop(Drives.B + "sdb1")
        bus.at_the_dialog = None
        self.disk["children"] = there
        with self.assertRaisesRegex(util.KiwiError, "or what is on it"):
            stick.write(self.image, name, bus=bus, drive=drive)
        self.assertEqual(bus.opened, [Drives.B + "sdb"])        # (the look at the dialog above)

    def test_what_either_look_finds_on_it_wants_the_name_typed(self):
        """UDisks2 and lsblk differ for a moment after a stick is plugged in: the drive is empty only when both say so."""
        for finds, on in (("UDisks2", "STICK (vfat)"), ("lsblk", "KIWI (vfat)"), ("lsblk, on the whole of it", "sdb (iso9660)"),
                          ("lsblk, a kind nobody knows", "sdb (no file system)")):
            bus, asked, out = Drives(self.target), [], io.StringIO()
            for k in ("children", "fstype", "mountpoints"):
                self.disk.pop(k, None)
            if finds != "UDisks2":
                del bus.tree[Drives.B + "sdb1"]
            if finds == "lsblk":
                self.disk["children"] = [{"name": "sdb1", "type": "part", "fstype": "vfat", "label": "KIWI"}]
            elif "whole" in finds:
                self.disk["fstype"] = "iso9660"
            elif "nobody" in finds:
                self.disk["mountpoints"] = ["/run/media/a/x"]
            with self.subTest(finds=finds), mock.patch.object(stick, "usb_sticks", lambda: []), mock.patch.object(stick, "Bus", lambda: bus), \
                    mock.patch.object(sys.stdin, "isatty", lambda: True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), \
                    mock.patch("builtins.input", lambda q: asked.append(q) or "y"):
                self.assertEqual(stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"][3], [on])       # (the app's question)
                cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
                self.assertTrue(asked[0].endswith("Type its name, sdb: "), asked[0])
                self.assertIn("/dev/sdb is not empty: %s" % on, out.getvalue())
                self.assertEqual((bus.unmounted, bus.opened), ([], []))

    def test_what_is_on_it_is_what_both_looks_find_together(self):
        """UDisks2 knows the first partition, lsblk the second already: the question names both."""
        bus = Drives(self.target)
        self.disk["children"] = [{"name": "sdb1", "type": "part", "fstype": "vfat", "label": "STICK"},
                                 {"name": "sdb2", "type": "part", "fstype": "ext4", "label": "photos"}]
        self.assertEqual(stick.on_it(bus.tree, "/dev/sdb"), ["STICK (vfat)", "photos (ext4)"])
        self.disk["children"] = [{"name": "sdb1", "type": "part"}]
        self.assertEqual(stick.on_it(bus.tree, "/dev/sdb"), ["STICK (vfat)"])       # (what only one of them knows of a partition counts)

    def test_a_drive_formatted_after_the_question_is_not_written(self):
        """UDisks2 still has the old file system, only lsblk has the new one: in place of the same partition, or of the whole drive."""
        for whole in (False, True):
            bus = Drives(self.target)
            at = self.disk if whole else {"name": "sdb1", "type": "part"}
            self.disk.pop("children", None)
            if whole:
                del bus.tree[Drives.B + "sdb1"]
            else:
                self.disk["children"] = [at]
            at.update(fstype="vfat", label="OLD")
            name, _fixed, drive, _on = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"]
            for new in ({"fstype": "ext4"}, {"label": "photos"}):
                with self.subTest(whole=whole, new=new), mock.patch.dict(at, new), self.assertRaisesRegex(util.KiwiError, "or what is on it"):
                    stick.write(self.image, name, bus=bus, drive=drive)
            self.assertEqual((bus.unmounted, bus.opened), ([], []))
            for k in ("fstype", "label"):
                self.disk.pop(k, None)

    def test_a_drive_that_only_its_mount_shows_as_not_empty(self):
        """A file system nobody knows on the whole drive: mounted after the question, it is not written. Mounted when it was asked about,
        it is unmounted and written, and that its mount is gone then is no other drive."""
        bus = Drives(self.target)
        del bus.tree[Drives.B + "sdb1"], self.disk["children"]
        whole = bus.tree[Drives.B + "sdb"]
        name, _fixed, drive, on = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"]
        self.assertEqual(on, [])

        def mounted(on=True):
            whole[stick.FS] = {"MountPoints": [b"/run/media/a/x\0"] if on else []}
            self.disk["mountpoints"] = ["/run/media/a/x"] if on else []
        mounted()
        with self.assertRaisesRegex(util.KiwiError, "or what is on it"):
            stick.write(self.image, name, bus=bus, drive=drive)
        self.assertEqual((bus.unmounted, bus.opened), ([], []))
        name, _fixed, drive, on = stick.about(["/dev/sdb"], bus=bus)["/dev/sdb"]
        self.assertEqual(on, ["sdb (no file system)"])
        bus.unmount = lambda path: (bus.unmounted.append(path), mounted(False))
        self.assertEqual(stick.write(self.image, name, bus=bus, drive=drive), os.path.getsize(self.image))
        self.assertEqual((bus.unmounted, bus.opened), ([Drives.B + "sdb"], [Drives.B + "sdb"]))

    def test_the_last_look_is_right_before_unmounting(self):
        """A LUKS volume on the drive opened, or a partition mounted by hand, after the first look: nothing is unmounted."""
        def opened(bus):
            self.disk["children"][0]["children"] = [{"name": "luks-1", "type": "crypt", "mountpoints": []}]

        def mounted(bus):
            bus.tree[Drives.B + "sdb2"] = {stick.BLOCK: {"Device": b"/dev/sdb2\0", "Drive": Drives.D + "stick"}, stick.FS: {"MountPoints": [b"/mnt\0"]}}
        for came, why in ((opened, "Close the LUKS volume on this drive first"), (mounted, "Unmount /mnt first")):
            bus, looks, seen = Drives(self.target), [], Drives.objects
            self.disk["children"] = [{"name": "sdb1", "type": "part"}]

            def objects():
                looks.append(1)
                if len(looks) == 2:         # (1: the checks at the start)
                    came(bus)
                return seen(bus)
            bus.objects = objects
            with self.subTest(why=why), self.assertRaisesRegex(util.KiwiError, why):
                stick.write(self.image, "/dev/sdb", bus=bus)
            self.assertEqual((bus.unmounted, bus.opened), ([], []))

    def test_the_help_says_what_erase_leaves_out(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["stick", "--help"])
        self.assertIn("also a drive that is not empty: no name is typed", " ".join(out.getvalue().split()))

    def test_a_checksum_beside_it_is_the_one_that_is_checked(self):
        for name, beside, there in (("a.iso", ".install", True), ("a.iso", ".sha256", False), ("a.img", ".sha256", True), ("a.img.xz", ".sha256", True),
                                    ("a.img", ".install", False), ("a.bin", ".sha256", False)):
            path = os.path.join(self.tmp, name)
            with open(path + beside, "w"):
                pass
            self.assertEqual(stick.recorded(path), there, (name, beside))
            os.unlink(path + beside)

    def test_udisks_says_why(self):
        class Error(Exception):
            def __init__(self, message):
                self.message = message
        bus = stick.Bus.__new__(stick.Bus)
        bus.Gio, bus.GLib, bus.conn = mock.Mock(), mock.Mock(Error=Error), mock.Mock()
        bus.Gio.DBusError.get_remote_error.return_value = "org.freedesktop.UDisks2.Error.DeviceBusy"
        bus.Gio.DBusError.strip_remote_error.return_value = True        # what Gio answers
        bus.conn.call_sync.side_effect = Error("GDBus.Error:org.freedesktop.UDisks2.Error.DeviceBusy: Device /dev/sdb1 is busy")
        with self.assertRaises(util.KiwiError) as e:
            bus.unmount("/org/freedesktop/UDisks2/block_devices/sdb1")
        self.assertEqual(str(e.exception), "UDisks2: Device /dev/sdb1 is busy")

    def test_the_bus_waits_for_the_person_at_the_dialog(self):
        # polkit's dialog waits for a password: the bus's own 25 s cut the first real write off (the trial, 26 Dec 2026)
        bus = stick.Bus.__new__(stick.Bus)
        bus.Gio, bus.GLib, bus.conn = mock.Mock(), mock.Mock(), mock.Mock()
        bus.conn.call_with_unix_fd_list_sync.return_value = (mock.Mock(unpack=lambda: (0,)), mock.Mock(steal_fds=lambda: [7]))
        bus.unmount("/org/freedesktop/UDisks2/block_devices/sdb1")
        self.assertEqual(bus.open_for_writing("/org/freedesktop/UDisks2/block_devices/sdb"), 7)
        self.assertEqual(bus.conn.call_sync.call_args[0][7], stick.A_PERSON)
        self.assertEqual(bus.conn.call_with_unix_fd_list_sync.call_args[0][7], stick.A_PERSON)
        self.assertGreater(stick.A_PERSON, 3600 * 1000)
        # the list of drives asks nobody: a UDisks2 that does not answer is an error after a while, not a wait for good
        bus.conn.call_sync.return_value = mock.Mock(unpack=lambda: ({},))
        self.assertEqual(bus.objects(), {})
        self.assertEqual(bus.conn.call_sync.call_args[0][7], stick.A_MOMENT)
        self.assertLessEqual(stick.A_MOMENT, 60 * 1000)

    def test_the_command_asks_first_and_lists_the_sticks(self):
        out = io.StringIO()
        with mock.patch.object(stick, "usb_sticks", lambda: [("/dev/sdb", "16G SanDisk")]), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(out):
            cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image]))
            self.assertIn("USB sticks plugged in right now: /dev/sdb (16G SanDisk)", out.getvalue())
            with mock.patch.object(sys.stdin, "isatty", lambda: False), self.assertRaises(util.KiwiError) as e:
                cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb"]))
            self.assertIn("erases everything on /dev/sdb: run this in a terminal, or with --erase", str(e.exception))
            with mock.patch.object(stick, "Bus", lambda: Drives(self.target)):
                cli.cmd_stick(cli.build_parser().parse_args(["stick", self.image, "/dev/sdb", "--erase"]))
        self.assertIn("papaya.iso is on /dev/sdb (9 MB): take the stick out and start the machine from it", out.getvalue())
        with open(self.image, "rb") as a, open(self.target, "rb") as b:
            self.assertEqual(a.read(), b.read())


if __name__ == "__main__":
    unittest.main()
