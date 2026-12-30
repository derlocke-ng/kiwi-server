"""An install at a provider without a drive for the ISO (reinstall.py): what the company gets to read, who may answer at the first
login, and what a person is told when it stops in the middle."""
import json
import os
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from kiwiserver import config, install, iso, luks, providers, reinstall, remote, util
from kiwiserver.targets.coreos import install as coreos

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample"
OTHER = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsomebody"
NUM = "ab" * 32
FLEET = """defaults: { admin: { user: core, ssh_keys: ["%s"] }, domain: example.test }
hosts:
  quince: { role: bare, target: %%s, disk: auto, vps: { provider: %%s, server: "7" }%%s }
""" % KEY


class Case(unittest.TestCase):
    def setUp(self):
        self.d = self.enterContext(tempfile.TemporaryDirectory())

    def host(self, target="coreos", provider="hetzner", more=""):
        path = os.path.join(self.d, "fleet.yaml")
        util.write_text(path, FLEET % (target, provider, more))
        return config.Fleet.load(path).hosts["quince"]


class TestStart(Case):
    def test_only_public_things_in_the_start_configuration(self):
        got = reinstall.start_config(KEY, NUM)
        self.assertEqual(set(got), {"cloud-init", "ignition", "public"})
        self.assertTrue(got["cloud-init"].startswith("#!/bin/bash\n"))
        self.assertLess(len(got["ignition"]), 16384)        # Amazon's limit, the lowest of the companies'
        ign = json.loads(got["ignition"])
        self.assertEqual(ign["storage"]["files"][0]["contents"]["source"].partition(",")[0], "data:;base64")
        self.assertIn({"name": "zincati.service", "mask": True}, ign["systemd"]["units"])       # it would restart in the middle
        self.assertNotIn("PRIVATE", got["cloud-init"])
        self.assertEqual(subprocess.run(["bash", "-n"], input=got["cloud-init"], text=True).returncode, 0)

    def test_the_machine_says_what_kiwi_expects(self):
        os.makedirs(self.d + "/ssh")
        util.write_text(self.d + "/ssh/ssh_host_ed25519_key.pub", KEY + " root@stock\n")
        script = reinstall.PROOF_SH.replace("/etc/ssh/", self.d + "/ssh/").replace(reinstall.PROOF, self.d + "/proof") + "prove %s\n" % NUM
        subprocess.run(["bash", "-eu"], input=script, text=True, check=True)
        self.assertEqual(util.read_text(self.d + "/proof"), "ssh-ed25519 %s\n" % reinstall.sealed(NUM, *KEY.split()))


class TestFirstLogin(Case):
    def answers(self, presented, said, rc=0):
        def ssh(opts, tgt, command, stdin=None, timeout=60, **kw):
            seen = next(o for o in opts if o.startswith("UserKnownHostsFile=")).partition("=")[2]
            if presented:
                util.write_text(seen, "first-login %s\n" % presented)
            self.asked.append((tgt, command, stdin))
            return types.SimpleNamespace(returncode=rc, stdout=said.encode(), stderr=b"")
        self.asked = []
        return mock.patch.object(reinstall, "_ssh", ssh)

    def test_the_right_server(self):
        with self.answers(KEY, "ssh-rsa %s\nssh-ed25519 %s\n" % ("0" * 64, reinstall.sealed(NUM, *KEY.split()))):
            self.assertEqual(reinstall.proven("203.0.113.7", "root", ["cd" * 32, NUM], [], self.d), (NUM, [KEY]))
        self.assertEqual(self.asked, [("root@203.0.113.7", "cat /run/kiwi-proof /etc/ssh/ssh_host_*_key.pub", None)])       # nothing goes there
        # Its other keys count once they are proven too, and not because it says so.
        rsa = "ssh-rsa AAAAB3NzaC1yc2E"
        said = "ssh-ed25519 %s\nssh-rsa %%s\n%s root@it\n%s root@it\n" % (reinstall.sealed(NUM, *KEY.split()), KEY, rsa)
        for proof, want in ((reinstall.sealed(NUM, *rsa.split()), [KEY, rsa]), ("0" * 64, [KEY])):
            with self.answers(KEY, said % proof):
                self.assertEqual(reinstall.proven("203.0.113.7", "root", [NUM], [], self.d)[1], want)

    def test_somebody_in_between(self):
        # They have a host key of their own, and at best the proof of the real one, or one made with another number.
        for said in (reinstall.sealed(NUM, *KEY.split()), reinstall.sealed("cd" * 32, *OTHER.split()), "", "x"):
            with self.answers(OTHER, "ssh-ed25519 %s\n%s root@it\n" % (said, KEY)), self.assertRaises(reinstall.WrongKey) as e:
                reinstall.proven("203.0.113.7", "root", [NUM], [], self.d, "server 7")
            self.assertIn("Nothing was sent to it.", str(e.exception))

    def test_not_there_yet_and_then_there(self):
        said = [reinstall.NotYet("no"), reinstall.WrongKey("the system before"), (NUM, [KEY])]
        clock = iter(range(0, 1000, 10))
        with mock.patch.object(reinstall, "proven", side_effect=said):
            got = reinstall.wait_proven(lambda: "203.0.113.7", "root", NUM, [], self.d, 900, "it", sleep=lambda s: None, clock=lambda: next(clock))
        self.assertEqual(got, ("203.0.113.7", NUM, [KEY]))
        clock = iter(range(0, 10000, 500))
        with mock.patch.object(reinstall, "proven", side_effect=reinstall.WrongKey("stays")), self.assertRaises(reinstall.WrongKey):
            reinstall.wait_proven(lambda: "203.0.113.7", "root", NUM, [], self.d, 900, "it", sleep=lambda s: None, clock=lambda: next(clock))

    def test_the_number_and_the_record(self):
        h = self.host()
        num = reinstall.make_number(h)
        # Media made for later, for a machine that runs: it has no such number, and its next apply asks for none.
        self.assertEqual((reinstall.record(h), reinstall.first_login(h, lambda: "203.0.113.7")), ({}, ""))
        self.assertEqual(reinstall.make_number(h), num)         # (rendered again: the number stays the one on the media)
        reinstall.begin(h, "hetzner:7", True)
        self.assertEqual((reinstall.record(h)["number"], reinstall.media_number(h)), (num, ""))
        self.assertNotEqual(reinstall.make_number(h), num)      # the media made after this install have another
        self.assertEqual(os.stat(reinstall._path(h)).st_mode & 0o777, 0o600)
        for ask in (remote.target, remote.reach):
            with self.assertRaises(reinstall.NotProven):
                ask(h, "core@203.0.113.7")
        self.assertIsNone(remote.answering(h))

    def test_installed_by_hand_from_newer_media(self):
        h, known = self.host(), self.d + "/known_hosts"
        reinstall.make_number(h)
        reinstall.begin(h, "hetzner:7", False)
        newer = reinstall.make_number(h)
        with mock.patch.object(remote, "KNOWN_HOSTS", known), mock.patch.object(util, "ram_dir", return_value=self.d), \
                mock.patch.object(reinstall, "proven", return_value=(newer, [KEY])):
            self.assertEqual(reinstall.first_login(h, lambda: "203.0.113.7"), "203.0.113.7")
        rec = reinstall.record(h)
        self.assertEqual((rec["number"], rec["once"], rec["stage"], reinstall.media_number(h)), (newer, True, "proven", ""))
        # Media made for later: the machine that runs has another number, and its proven key goes on counting.
        reinstall.make_number(h)
        with mock.patch.object(remote, "KNOWN_HOSTS", known), mock.patch.object(util, "ram_dir", return_value=self.d), \
                mock.patch.object(reinstall, "proven", side_effect=reinstall.WrongKey("no")):
            self.assertEqual(reinstall.first_login(h, lambda: "203.0.113.9"), "203.0.113.9")
        self.assertIn("203.0.113.9 " + KEY, util.read_text(known))


class TestLook(Case):
    def test_what_would_stop_the_installer_unseen(self):
        fine = {"arch": "x86_64", "memory": "3900", "disks": ["/dev/sda"], "free": "20000", "kexec": "yes", "dhcp": "yes",
                "address": "203.0.113.7/24", "gateway": "203.0.113.1"}
        h = self.host()
        reinstall.fits(h, fine, 950)
        for change, words in (({"arch": "aarch64"}, "has a aarch64 processor"), ({"memory": "odd"}, "needs 4 GB"), ({"memory": "1900"}, "needs 4 GB"),
                              ({"disks": ["/dev/sda", "/dev/sdb"]}, "has 2 disks (/dev/sda, /dev/sdb)"), ({"kexec": None}, "kexec-tools"),
                              ({"free": "1000"}, "1000 MB free"), ({"dhcp": None}, "203.0.113.7/24 and the gateway 203.0.113.1")):
            with self.subTest(words=words), self.assertRaisesRegex(util.KiwiError, words.replace("(", r"\(").replace(")", r"\)")):
                reinstall.fits(h, dict(fine, **change), 950)
        self.assertEqual(reinstall.looked("arch x86_64\ndisk /dev/sda 100\ndisk /dev/sdb 7\ndhcp yes\nodd line here\n"),
                         {"arch": "x86_64", "disks": ["/dev/sda", "/dev/sdb"], "dhcp": "yes"})

    def test_systems(self):
        client = types.SimpleNamespace(name="Pear")
        for target in ("coreos", "ucore"):
            reinstall.refuse(self.host(target), client)
        for target, words in (("debian", "not yet Debian"), ("coreos-ram", "at every boot")):
            with self.assertRaisesRegex(util.KiwiError, words):
                reinstall.refuse(types.SimpleNamespace(name="quince", target=target), client)

    def test_no_private_address(self):
        here = types.SimpleNamespace(base=None)
        self.assertEqual(reinstall.reachable({"id": "7", "addresses": ["10.0.0.7", "2a01:4f8::1", "5.75.128.7"]}, here), "5.75.128.7")
        with self.assertRaises(reinstall.NoAddress):
            reinstall.reachable({"id": "7", "addresses": ["10.0.0.7"]}, here)


class TestInstall(Case):
    def run_it(self, **fails):
        said, client = [], mock.Mock(base=None)
        client.name = "Pear"
        client.server.return_value = {"id": "7", "addresses": ["5.75.128.7"]}
        client.state.side_effect = ["on", "on", "off"]
        client.reinstall.side_effect = fails.get("reinstall")
        media = os.path.join(self.d, "quince.iso")
        num = reinstall.make_number(self.host())
        client.power.side_effect = lambda *a: self.assertEqual(reinstall.record(self.host())["stage"], "installed")      # on record before it can answer
        util.write_text(media, "x")
        look = "arch x86_64\nmemory 3900\ndisk /dev/sda 1\nfree 9000\nkexec yes\ndhcp yes\n"

        def ssh(opts, tgt, command, stdin=None, timeout=60, **kw):
            self.assertIn("StrictHostKeyChecking=yes", opts)
            return types.SimpleNamespace(returncode=0, stdout=(b"started\n" if stdin else look.encode()), stderr=b"")
        with mock.patch.object(reinstall, "_ssh", ssh), mock.patch.object(reinstall, "_copy", side_effect=fails.get("copy")), \
                mock.patch.object(reinstall, "wait_proven", side_effect=fails.get("login"), return_value=("5.75.128.7", num, [KEY])), \
                mock.patch.object(remote, "KNOWN_HOSTS", self.d + "/known_hosts"), \
                mock.patch.object(util, "ram_dir", return_value=self.d), mock.patch.object(util, "warn", said.append):
            try:
                reinstall.install(client, self.host(), {"id": "7"}, media, "0" * 64, said.append,
                                  lambda: reinstall.begin(self.host(), "hetzner:7", True), sleep=lambda s: None)
            except util.KiwiError as e:
                said.append(e)
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith("kiwi-install-")], [])     # the login key is gone
        return client, said

    def test_every_step(self):
        client, said = self.run_it()
        self.assertEqual([c[0] for c in client.method_calls if c[0] in ("reinstall", "power")], ["reinstall", "power"])
        client.power.assert_called_once_with("7", True)
        self.assertFalse([s for s in said if isinstance(s, Exception) or "costs money" in s], said)

    def test_a_failure_names_the_server_and_that_it_costs_money(self):
        for where in ("login", "copy"):
            client, said = self.run_it(**{where: util.KiwiError("broke")})
            self.assertIn("quince: Server 7 at Pear is erased and runs a temporary system. It costs money until you delete it there. "
                          "Install again starts from the beginning.", said)
            client.power.assert_not_called()
        self.assertTrue([s for s in self.run_it(reinstall=util.KiwiError("no answer"))[1] if "may be erased already" in str(s)])

    def test_the_firewall_is_named(self):
        said = self.run_it(login=reinstall.NotYet("server 7 does not answer over SSH."))[1]
        self.assertIn("Is port 22 open for it in the firewall at Pear?", str(said[-1]))


class TestMedia(Case):
    def test_a_one_time_password_and_no_tpm(self):
        h = self.host()
        once = luks.install_key(h)
        self.assertRegex(once, r"^%s\Z" % util.TYPED_PASSWORD)
        h.unlock_once = {"number": NUM, "uuid": "11111111-2222-4333-8444-555555555555", "key": once}
        bu = coreos.build_butane(h, "true\n")
        self.assertNotIn("boot_device", bu)
        (disk,) = bu["storage"]["luks"]
        self.assertEqual((disk["name"], disk["uuid"], disk["key_file"], disk["wipe_volume"]), ("root", h.unlock_once["uuid"], {"inline": once}, True))
        self.assertTrue(bu["storage"]["disks"][0]["partitions"][0]["resize"])       # growfs: "unknown LUKS device" (the lab, 29 Dec 2026)
        self.assertIn(reinstall.UNIT, [u["name"] for u in bu["systemd"]["units"]])
        with mock.patch.object(coreos, "to_ignition"):
            argv, _mid = iso.customize_args(None, h, self.d + "/q.ign", self.d)
        self.assertEqual(argv[argv.index("--dest-karg-append") + 1], "rd.luks.key=11111111-2222-4333-8444-555555555555=/kiwi-install.key:LABEL=boot")
        post = util.read_text(argv[argv.index("--post-install") + 1])
        self.assertLess(post.index("key=%s\n" % once), post.index("systemctl poweroff"))
        self.assertEqual(subprocess.run(["bash", "-n"], input=post, text=True).returncode, 0)
        self.assertNotIn("tpm_version_major", util.read_text(argv[argv.index("--pre-install") + 1]))

    def test_which_machines(self):
        self.assertTrue(luks.opens_itself_once(self.host()) and luks.uses_one_time_key(self.host()) and luks.wants_reencrypt(self.host()))
        self.assertTrue(luks.opens_itself_once(self.host("ucore", "aws")))
        for h in (self.host(provider="netcup"), self.host(provider="digitalocean"), self.host(more=", encryption: false"),
                  self.host(more=", coreos: { luks: { name: root } }")):
            self.assertFalse(luks.opens_itself_once(h) or luks.uses_one_time_key(h))

    def test_the_words_of_an_install_that_was_not_seen_to_finish(self):
        old = {"pending": True, "name": "quince", "key": "x.iso"}
        words = install.previous({"provider": "hetzner", "sid": "7", "before": {"server": old}})
        self.assertIn("quince on Hetzner Cloud server 7 started", words)
        self.assertIn("costs money until you delete it", words)
        self.assertIn("still attached at netcup", install.previous({"provider": "", "sid": "7", "before": {"server": old}}))


class TestCleanUp(Case):
    """The two shell scripts, run here with stand-ins for what only a machine has."""
    def shell(self, script, **tools):
        os.makedirs(self.d + "/bin", exist_ok=True)
        for name, text in tools.items():
            util.write_text("%s/bin/%s" % (self.d, name.replace("_", "-")), "#!/bin/sh\n" + text, 0o755)
        script = script.replace("/boot/", self.d + "/boot/").replace("/etc/", self.d + "/etc/").replace("/run/kiwi-luks", self.d + "/kiwi-luks")
        return subprocess.run(["sh", "-c", script], capture_output=True, text=True, env=dict(os.environ, PATH=self.d + "/bin:" + os.environ["PATH"]))

    def clean(self, **more):
        kargs = self.d + "/kargs"
        tools = dict(unshare='shift; exec "$@"', mount="exit 0", systemctl="exit 0", cryptsetup="exit 1", findmnt="exit 1", lsblk="exit 0", sleep="exit 0",
                     rpm_ostree='case "$*" in *delete*) k=${2#--delete-if-present=}; tr " " "\\n" < %s | grep -vxF "$k" | tr "\\n" " " > %s.new; mv %s.new %s;; '
                                '*) cat %s;; esac' % ((kargs,) * 5))
        script = luks.FORGET_BOOT_KEY.replace("own_disk\n    if crypt", "dev=/dev/sda4\n    if crypt").replace("@PAUSE@", "0")
        return self.shell(script, **dict(tools, **more))

    def left(self):
        os.makedirs(self.d + "/boot", exist_ok=True)
        os.makedirs(self.d + "/etc/luks", exist_ok=True)
        os.makedirs(self.d + "/etc/systemd/system", exist_ok=True)
        os.makedirs(self.d + "/etc/kiwi-server", exist_ok=True)
        util.write_text(self.d + "/boot/kiwi-install.key", "once")
        util.write_text(self.d + "/etc/crypttab", "root UUID=1 %s/etc/luks/root luks\ndata UUID=2 /etc/luks/data luks\n" % "")
        for f in ("luks/root", "luks/data", "systemd/system/" + reinstall.UNIT, "kiwi-server/first-login", "kiwi-server/first-login.sh"):
            util.write_text(self.d + "/etc/" + f, "x")
        util.write_text(self.d + "/kargs", "root=UUID=0 rd.luks.key=1111=/kiwi-install.key:LABEL=boot rd.luks.key=2222=/data.key:LABEL=boot quiet\n")

    def test_everything_goes_and_a_second_run_is_well_too(self):
        self.left()
        for _ in range(2):
            r = self.clean()
            self.assertEqual((r.returncode, r.stdout.split()[-1:]), (0, ["clean"]), r.stderr)
        self.assertFalse(os.path.exists(self.d + "/boot/kiwi-install.key"))
        self.assertEqual(util.read_text(self.d + "/kargs").split(), ["root=UUID=0", "rd.luks.key=2222=/data.key:LABEL=boot", "quiet"])
        self.assertEqual(util.read_text(self.d + "/etc/crypttab"), "data UUID=2 /etc/luks/data luks\n")
        self.assertEqual([os.path.exists(self.d + "/etc/" + f) for f in ("luks/root", "luks/data", "kiwi-server/first-login", "systemd/system/" + reinstall.UNIT)],
                         [False, True, False, False])

    def test_what_fails_is_said_and_the_next_run_goes_on(self):
        for tools, words in (({"mount": "exit 1"}, "could not be removed"), ({"cryptsetup": "exit 0"}, "still opens with the one-time LUKS password"),
                             ({"rpm_ostree": "exit 1"}, "kernel argument"),
                             ({"rpm_ostree": 'case "$*" in *delete*) exit 1;; *) cat %s/kargs;; esac' % self.d}, "kernel argument")):
            with self.subTest(words=words):
                self.left()
                r = self.clean(**tools)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn("clean", r.stdout.split())
                self.assertIn(words, r.stderr)
                self.assertEqual(self.clean().stdout.split()[-1:], ["clean"])

    def test_the_record_goes_only_after_that(self):
        h = self.host(more=", encryption: false")       # (the files of the first login are there without encryption too)
        reinstall.make_number(h)
        reinstall.begin(h, "hetzner:7", False)
        for said in (b"", b"none\n", util.KiwiError("cut off")):
            with mock.patch.object(remote, "run", side_effect=[said]), self.assertRaises(util.KiwiError):
                reinstall.finish(h, "core@203.0.113.7")
            self.assertTrue(reinstall.record(h))
        with mock.patch.object(remote, "run", return_value=b"clean\n") as run:
            reinstall.finish(h, "core@203.0.113.7")
            reinstall.finish(h, "core@203.0.113.7")
        self.assertEqual((reinstall.record(h), run.call_count), ({}, 1))

    def test_the_password_on_the_boot_partition_is_read_back(self):
        os.makedirs(self.d + "/boot")
        part = dict(udevadm="exit 0", lsblk="echo '/dev/sda3 ext4 boot'", sync="exit 0", umount='rm -f "$1"/kiwi-install.key; exit 0',
                    mount='[ "$1" = -o ] && shift 2; echo mounted >> %s/log; [ -f %s/kept ] && cp %s/kept "$2/kiwi-install.key"; exit 0' % ((self.d,) * 3))
        script = iso.once_script("it's $one.with.dots", "auto")
        util.write_text(self.d + "/kept", "it's $one.with.dots")
        r = self.shell(script, **part)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for change in ({"lsblk": "exit 0"}, {"lsblk": "echo '/dev/sda3 ext4 boot'; echo '/dev/sdb3 ext4 boot'"}, {"mount": "exit 1"}):
            self.assertNotEqual(self.shell(script, **dict(part, **change)).returncode, 0, change)
        util.write_text(self.d + "/kept", "it")         # what lies there is not what was written
        self.assertNotEqual(self.shell(script, **part).returncode, 0)
        self.assertIn(" /dev/sdb | awk", iso.once_script("k", "/dev/sdb"))


class TestSwap(Case):
    """What the install gave the machine counts, whatever its settings say since."""
    def swap(self, h, *answers):
        with mock.patch.object(remote, "run", side_effect=list(answers)) as run:
            luks.swap(h, "core@203.0.113.7")
        return [c.args[1] for c in run.call_args_list]

    def installed(self):
        h = self.host()
        reinstall.make_number(h)
        luks.install_key(h)
        reinstall.begin(h, "hetzner:7", True)
        return h

    def test_settings_changed_since(self):
        for more in (", encryption: false", ", coreos: { luks: { name: root } }"):
            self.installed()
            h = self.host(more=more)
            self.assertFalse(luks.opens_itself_once(h))
            sent = self.swap(h, b"swapped /dev/sda4\n", b"")
            self.assertEqual(sent, [luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT])
            self.assertFalse(os.path.exists(luks.once_file(h)))
            # The next apply, after a cut in the clean-up: it looks once that the password on record opens the disk.
            self.assertEqual(self.swap(h, b"current /dev/sda4\n"), [luks.SWAP_SCRIPT])
            reinstall.forget(h)
            os.remove(luks.key_file(h))

    def test_installed_by_hand(self):
        h = self.host()
        luks.install_key(h)
        with self.assertRaises(util.KiwiError):
            self.swap(h, b"swapped /dev/sda4\n", b"", util.KiwiError("cut off"))
        self.assertEqual(self.swap(h, b"already /dev/sda4\n", b"", b"clean\n")[-1], luks.FORGET_BOOT_KEY.replace("@PAUSE@", "10"))

    def test_encryption_set_after_an_install_without(self):
        h = self.host(more=", encryption: false")
        reinstall.make_number(h)
        reinstall.begin(h, "hetzner:7", False)
        self.assertFalse(luks.uses_one_time_key(self.host()))

    def test_the_one_time_password_lost(self):
        h = self.installed()
        os.remove(luks.once_file(h))
        with self.assertRaisesRegex(util.KiwiError, "one-time LUKS password of its install is gone"):
            self.swap(h)
        util.write_text(luks.key_file(h), "of the system before")
        with self.assertRaisesRegex(util.KiwiError, "Install it again"):
            self.swap(h, b"none\n")

    def test_cut_off_in_the_middle(self):
        h = self.installed()
        with self.assertRaises(util.KiwiError):
            self.swap(h, b"swapped /dev/sda4\n", util.KiwiError("cut off"))
        self.assertTrue(luks.one_time_key(h))
        self.assertEqual(self.swap(h, b"already /dev/sda4\n", b""), [luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT])       # its volume key again
        self.assertEqual((luks.one_time_key(h), bool(luks.current_key(h))), ("", True))


class TestProviders(unittest.TestCase):
    def test_the_plug_in_gets_the_configuration(self):
        p = providers.session(providers.get("hetzner"), "/nowhere", None)
        with mock.patch.object(p, "_ask") as ask:
            p.reinstall_ready("7")
            ask.assert_called_once_with("reinstall_ready", id="7")
            p.reinstall("7", reinstall.start_config(KEY, NUM))
        self.assertEqual((ask.call_args.args, set(ask.call_args.kwargs["start"])), (("reinstall",), {"cloud-init", "ignition", "public"}))

    def test_the_question_says_what_costs_money_besides(self):
        p = {"name": "quince", "provider": "ionos", "ref": "7", "sid": "7", "address": "", "build": True, "target": "coreos", "disk": "auto",
             "erase": [], "mirror": [], "data": [], "image": {}, "before": {"server": None}}
        self.assertTrue(install.question(p).endswith("Everything on that server is erased. IONOS makes a new volume and then deletes the old one. "
                                                     "For some minutes both cost money."))
        self.assertTrue(install.question(dict(p, provider="hetzner")).endswith("Everything on that server is erased."))

    def test_netcup_stays_with_its_drive(self):
        self.assertFalse(providers.reinstalls("netcup"))
        self.assertEqual((providers.installs("netcup"), providers.installs_name("netcup"), providers.called("")), ("netcup",) * 3)
        self.assertEqual((providers.installs_name("hetzner"), providers.installs_name("digitalocean")), ("Hetzner Cloud", ""))


if __name__ == "__main__":
    unittest.main()
