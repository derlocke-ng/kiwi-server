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
            self.assertEqual(reinstall.proven("203.0.113.7", "root", NUM, [], self.d), KEY)
        self.assertEqual(self.asked, [("root@203.0.113.7", "cat /run/kiwi-proof", None)])       # nothing goes there

    def test_somebody_in_between(self):
        # They have a host key of their own, and at best the proof of the real one, or one made with another number.
        for said in (reinstall.sealed(NUM, *KEY.split()), reinstall.sealed("cd" * 32, *OTHER.split()), "", "x"):
            with self.answers(OTHER, "ssh-ed25519 %s\n" % said), self.assertRaises(reinstall.WrongKey) as e:
                reinstall.proven("203.0.113.7", "root", NUM, [], self.d, "server 7")
            self.assertIn("Nothing was sent to it.", str(e.exception))

    def test_not_there_yet_and_then_there(self):
        said = [reinstall.NotYet("no"), reinstall.WrongKey("the system before"), KEY]
        clock = iter(range(0, 1000, 10))
        with mock.patch.object(reinstall, "proven", side_effect=said):
            got = reinstall.wait_proven(lambda: "203.0.113.7", "root", NUM, [], self.d, 900, "it", sleep=lambda s: None, clock=lambda: next(clock))
        self.assertEqual(got, ("203.0.113.7", KEY))
        clock = iter(range(0, 10000, 500))
        with mock.patch.object(reinstall, "proven", side_effect=reinstall.WrongKey("stays")), self.assertRaises(reinstall.WrongKey):
            reinstall.wait_proven(lambda: "203.0.113.7", "root", NUM, [], self.d, 900, "it", sleep=lambda s: None, clock=lambda: next(clock))

    def test_on_record_once_and_the_number_gone(self):
        h, known = self.host(), self.d + "/known_hosts"
        util.write_text(known, "203.0.113.7,203.0.113.8 %s\n203.0.113.9 %s\n" % (OTHER, OTHER))
        num = reinstall.make_number(h)
        # Media made for later, for a machine that runs: it has no such number, and its next apply asks for none.
        self.assertEqual((reinstall.number_of(h), reinstall.first_login(h, lambda: "203.0.113.7")), ("", ""))
        self.assertEqual(reinstall.make_number(h), num)         # (rendered again: the number stays the one on the media)
        reinstall.expect(h)
        self.assertNotEqual(reinstall.make_number(h), num)      # the media made after this install have another
        self.assertEqual(os.stat(reinstall.number_path(h)).st_mode & 0o777, 0o600)
        with mock.patch.object(remote, "KNOWN_HOSTS", known), mock.patch.object(reinstall, "proven", return_value=KEY) as proven:
            self.assertEqual(reinstall.first_login(h, lambda: "203.0.113.7"), "203.0.113.7")
            self.assertEqual(proven.call_args.args[2], num)
            self.assertEqual(reinstall.first_login(h, lambda: "203.0.113.7"), "")        # proven once
        self.assertEqual(util.read_text(known), "203.0.113.9 %s\n203.0.113.7 %s\n" % (OTHER, KEY))


class TestLook(Case):
    def test_what_would_stop_the_installer_unseen(self):
        fine = {"arch": "x86_64", "memory": "3900", "disks": ["/dev/sda"], "free": "20000", "kexec": "yes", "dhcp": "yes",
                "address": "203.0.113.7/24", "gateway": "203.0.113.1"}
        h = self.host()
        reinstall.fits(h, fine, 950)
        for change, words in (({"arch": "aarch64"}, "has a aarch64 processor"), ({"memory": "1900"}, "needs 4 GB"),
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
        client.power.side_effect = lambda *a: self.assertEqual(reinstall.number_of(self.host()), num)      # expected before it can answer
        util.write_text(media, "x")
        look = "arch x86_64\nmemory 3900\ndisk /dev/sda 1\nfree 9000\nkexec yes\ndhcp yes\n"

        def ssh(opts, tgt, command, stdin=None, timeout=60, **kw):
            self.assertIn("StrictHostKeyChecking=yes", opts)
            return types.SimpleNamespace(returncode=0, stdout=(b"started\n" if stdin else look.encode()), stderr=b"")
        with mock.patch.object(reinstall, "_ssh", ssh), mock.patch.object(reinstall, "_copy", side_effect=fails.get("copy")), \
                mock.patch.object(reinstall, "wait_proven", side_effect=fails.get("login"), return_value=("5.75.128.7", KEY)), \
                mock.patch.object(util, "ram_dir", return_value=self.d), mock.patch.object(util, "warn", said.append):
            try:
                reinstall.install(client, self.host(), {"id": "7"}, media, "0" * 64, said.append, sleep=lambda s: None)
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
        h.unlock_once = {"number": NUM, "uuid": "11111111-2222-4333-8444-555555555555", "key": "once"}
        bu = coreos.build_butane(h, "true\n")
        self.assertNotIn("boot_device", bu)
        (disk,) = bu["storage"]["luks"]
        self.assertEqual((disk["name"], disk["uuid"], disk["key_file"], disk["wipe_volume"]), ("root", h.unlock_once["uuid"], {"inline": "once"}, True))
        self.assertTrue(bu["storage"]["disks"][0]["partitions"][0]["resize"])       # growfs: "unknown LUKS device" (the lab, 29 Dec 2026)
        self.assertIn(reinstall.UNIT, [u["name"] for u in bu["systemd"]["units"]])
        with mock.patch.object(coreos, "to_ignition"):
            argv, _mid = iso.customize_args(None, h, self.d + "/q.ign", self.d)
        self.assertEqual(argv[argv.index("--dest-karg-append") + 1], "rd.luks.key=11111111-2222-4333-8444-555555555555=/kiwi-install.key:LABEL=boot")
        post = util.read_text(argv[argv.index("--post-install") + 1])
        self.assertLess(post.index("'once'"), post.index("systemctl poweroff"))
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


class TestProviders(unittest.TestCase):
    def test_the_plug_in_gets_the_configuration(self):
        p = providers.session(providers.get("hetzner"), "/nowhere", None)
        with mock.patch.object(p, "_ask") as ask:
            p.reinstall("7", reinstall.start_config(KEY, NUM))
        self.assertEqual((ask.call_args.args, set(ask.call_args.kwargs["start"])), (("reinstall",), {"cloud-init", "ignition", "public"}))

    def test_netcup_stays_with_its_drive(self):
        self.assertFalse(providers.reinstalls("netcup"))
        self.assertEqual((providers.installs("netcup"), providers.installs_name("netcup"), providers.called("")), ("netcup",) * 3)
        self.assertEqual((providers.installs_name("hetzner"), providers.installs_name("digitalocean")), ("Hetzner Cloud", ""))


if __name__ == "__main__":
    unittest.main()
