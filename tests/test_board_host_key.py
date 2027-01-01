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
        self.enterContext(mock.patch.object(remote, "run", self.there))

    def key(self, name, kind):
        path = os.path.join(self.tmp, name)
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-f", path], check=True)
        return " ".join(util.read_text(path + ".pub").split()[:2])

    def there(self, tgt, script, data=None, runner=None, strict=False, **kwargs):
        """The board: it takes a login only from somebody who knows one of the keys that it offers."""
        self.asked.append((script, strict))
        proof = remote._SETUP_KEYS.get(remote.address_of(tgt))
        if strict and proof and not set(remote._keys_at("kiwi-setup", proof)) & set(self.offers):
            raise util.KiwiError("Host key verification failed.")
        return ("%s\n%s\n" % (self.image, self.own)).encode() if script == media._BOTH_KEYS else b""

    def record(self, *lines):
        util.write_text(self.known, "".join("%s %s\n" % line for line in lines))

    def trust(self):
        media.trust_own_key(self.h, self.tgt, contextlib.nullcontext())

    def test_every_way_to_the_board_knows_its_own_key(self):
        name = self.h.hostname
        self.record((name, self.image), ("[%s]:2200" % self.lan, self.image), (self.vpn, self.image), (self.lease, self.image))
        self.trust()
        for at in (name, "[%s]:2200" % self.lan, self.vpn, self.lease):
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
        with remote.setup_key(self.lease, [self.image]) as path:
            with self.assertRaisesRegex(util.KiwiError, "Host key verification failed"):
                self.trust()
            self.assertEqual(remote._SETUP_KEYS[self.lease], path)          # a setup under way goes on with its own proof
            self.assertEqual(remote._keys_at("kiwi-setup", path), [self.image])
        self.assertEqual(util.read_text(self.known), before)
        self.assertNotIn(self.lease, remote._SETUP_KEYS)

    def test_a_board_whose_own_key_counts_already_is_not_asked(self):
        self.record((self.lan, self.own))
        self.trust()
        self.assertEqual(self.asked, [])

    def test_a_key_of_an_older_install_is_left_alone(self):
        old = self.key("older", "ecdsa")
        self.record((self.lan, old))
        self.trust()
        self.assertEqual(remote._keys_at(self.lan), [old])
        self.assertEqual([strict for _s, strict in self.asked], [False])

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
        for why in (util.KiwiError("The board stopped."), OSError("The disk is full.")):
            said = self.apply(mock.Mock(side_effect=why))
            self.assertTrue([s for s in said if "the SSH host key of its image still counts: %s" % why in s], said)
