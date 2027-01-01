"""A board image brings an SSH host key for the first login. Once the board has shown its own one, the network trusts only that."""
import contextlib
import os
import subprocess
import threading
from unittest import mock

import test_kiwiserver as server
from kiwiserver import remote, util
from kiwiserver.targets.armbian import media


class BoardKey(server.StoreBase):
    lan, vpn, lease = "192.168.1.31", "10.8.0.31", "192.168.1.55"
    tgt = "core@" + lease

    def setUp(self):
        super().setUp()
        net = {"dhcp": False, "address": self.lan + "/24", "gateway": "192.168.1.1"}
        self.f = self.fleet({"defaults": self.base_defaults(target="armbian"), "hosts": {
            "fig": {"armbian": {"board": "odroidn2", "encrypt": True, "builder": "lime"}, "network": net},
            "pear": {"armbian": {"board": "odroidn2", "encrypt": True, "builder": "lime"}, "network": dict(net, address="192.168.1.32/24")}}})
        self.h = self.f.hosts["fig"]
        self.h.role_settings["vpn_ip"] = self.vpn
        self.h.admin["ssh_port"] = 2200
        self.known = self.f.resolve_path("secrets/known_hosts")
        remote.configure(self.known)
        self.image, self.own, self.other = self.key("image", "ecdsa"), self.key("own", "ed25519"), self.key("other", "ed25519")
        self.offers, self.asked = [self.image, self.own], []
        self.real = subprocess.run
        self.enterContext(mock.patch.object(remote, "run", self.there))
        self.enterContext(mock.patch.object(remote.subprocess, "run", self.ssh))

    def key(self, name, kind):
        path = os.path.join(self.tmp, name)
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", path], check=True)
        return " ".join(util.read_text(path + ".pub").split()[:2])

    def there(self, tgt, script, *_args, **_kwargs):
        self.asked.append(script)
        return ("%s\n%s\n" % (self.image, self.own)).encode() if script == media._BOTH_KEYS else b""

    def ssh(self, argv, **kwargs):
        """The board: it lets somebody in only who knows one of the keys that it offers. Everything but ssh runs."""
        if argv[0] != "ssh":
            return self.real(argv, **kwargs)
        said = [argv[i + 1].split("=", 1) for i, x in enumerate(argv) if x == "-o"]
        opts = {k: v for k, v in reversed(said)}           # (ssh takes the first value of an option)
        self.assertEqual([opts[k] for k in ("StrictHostKeyChecking", "GlobalKnownHostsFile", "KnownHostsCommand", "VerifyHostKeyDNS")],
                         ["yes", "/dev/null", "none", "no"])
        known = remote._keys_at(opts["HostKeyAlias"], opts["UserKnownHostsFile"])
        self.asked.append("login")
        return subprocess.CompletedProcess(argv, 0 if set(known) & set(self.offers) else 255, b"", b"")

    def record(self, *lines):
        util.write_text(self.known, "".join("%s %s\n" % line for line in lines))

    def trust(self):
        media.trust_own_key(self.h, self.tgt, contextlib.nullcontext())

    def test_every_way_to_the_board_knows_its_own_key(self):
        name = self.h.hostname
        every = (name, "[%s]:22" % name, "[%s]:2200" % self.lan, self.vpn, self.lease, "[%s]:3022" % self.lease)
        self.record(*[(at, self.image) for at in every])
        self.tgt = "ssh://core@%s:3022" % self.lease
        self.trust()
        for at in every:
            self.assertEqual(remote._keys_at(at), [self.own], at)
        self.assertNotIn(self.image, util.read_text(self.known))

    def test_a_hashed_record_changes_too(self):
        self.record((self.lan, self.image), (self.lease, self.other))
        subprocess.run(["ssh-keygen", "-q", "-H", "-f", self.known], check=True, capture_output=True)
        self.assertNotIn(self.lan, util.read_text(self.known))
        self.trust()
        self.assertEqual(remote._keys_at(self.lan), [self.own])
        self.assertEqual(remote._keys_at(self.lease), [self.other])

    def test_only_this_board_and_this_key_change(self):
        lines = [("former.home,%s,192.168.1.32" % self.lan, self.image), ("192.168.1.32", self.other), (self.vpn, self.other)]
        self.record(*lines)
        self.trust()
        self.assertEqual(remote._keys_at(self.lan), [self.own])
        self.assertEqual(remote._keys_at("192.168.1.32"), [self.image, self.other])     # (pear's own address)
        self.assertEqual(remote._keys_at("former.home"), [self.image])
        self.assertEqual(remote._keys_at(self.vpn), [self.other])
        self.assertEqual(remote._keys_at("[%s]:2200" % self.lease), [])                 # (nothing new comes on record)

    def test_a_key_that_the_board_does_not_show_counts_for_nothing(self):
        self.record((self.lan, self.image))
        before, self.offers = util.read_text(self.known), [self.image]
        with self.assertRaisesRegex(util.KiwiError, "did not show its own"):
            self.trust()
        self.assertEqual(util.read_text(self.known), before)

    def test_two_commands_at_once_lose_no_line(self):
        util.write_text(self.known, "fig %s\n" % self.image)
        for change, left in ((lambda: remote.replace_key(["fig"], self.image, self.own), ["fig " + self.own]),
                             (lambda: remote.forget(["fig"]), []),
                             (lambda: remote.same_key(self.h, "fig"), None)):
            util.write_text(self.known, "fig %s\n" % self.image)
            with self.subTest(left=left):
                with remote.writing():
                    other = threading.Thread(target=change)
                    other.start()
                    other.join(0.3)
                    self.assertTrue(other.is_alive())
                    with open(self.known, "a", encoding="utf-8") as f:
                        f.write("lime %s\n" % self.other)
                other.join(20)
                got = util.read_text(self.known).splitlines()
                self.assertIn("lime " + self.other, got)
                if left is not None:
                    self.assertEqual([x for x in got if not x.startswith("lime")], left)

    def test_a_first_setup_is_left_alone(self):
        self.record((self.lan, self.image))
        before = util.read_text(self.known)
        with remote.setup_key(self.lease, [self.image]):
            self.trust()
        self.assertEqual((util.read_text(self.known), self.asked), (before, []))
        self.trust()
        self.assertEqual(remote._keys_at(self.lan), [self.own])

    def test_a_board_whose_own_key_counts_already_is_not_asked(self):
        self.record((self.lan, self.own))
        self.trust()
        self.assertEqual(self.asked, [])

    def test_a_key_of_an_older_install_is_left_alone(self):
        old = self.key("older", "ecdsa")
        self.record((self.lan, old))
        self.trust()
        self.assertEqual(remote._keys_at(self.lan), [old])
        self.assertEqual(self.asked, [media._BOTH_KEYS])

    def test_the_image_key_from_another_controller_goes_again(self):
        self.record((self.lan, self.image))
        self.trust()
        with open(self.known, "a", encoding="utf-8") as f:       # a sync with one that was away
            f.write("%s %s\n" % (self.lan, self.image))
        self.trust()
        self.assertEqual(util.read_text(self.known), "%s %s\n" % (self.lan, self.own))

    def apply(self, trust):
        from kiwiserver import cli
        said = []
        with mock.patch.object(media, "trust_own_key", trust), mock.patch.object(util, "warn", said.append), \
                mock.patch.object(remote, "run_apart", return_value=(0, self.tgt)), mock.patch.object(cli, "share", return_value=False), \
                mock.patch.object(cli.unlock, "grow"), mock.patch.object(cli, "without_tang"), \
                mock.patch.object(cli.luks, "swap"), mock.patch.object(cli.addressmod, "settle", return_value=self.tgt):
            rc, _, err = self.run_cli("apply", self.f.path, "fig", "--ssh", self.tgt)
        self.assertEqual(rc, 0, err)
        return said

    @server.needs_setup_keys
    def test_an_apply_does_it_at_its_end_and_goes_on_without_it(self):
        self.init()
        calls = []
        self.apply(lambda h, tgt, lock: calls.append((h.name, tgt, isinstance(lock, type(threading.Lock())))))
        self.assertEqual(calls, [("fig", self.tgt, True)])
        for why in (util.KiwiError("The board stopped."), OSError("The disk is full."), ValueError("The file is not text.")):
            said = self.apply(mock.Mock(side_effect=why))
            self.assertTrue([s for s in said if "the SSH host key of its image still counts: %s" % why in s], said)
