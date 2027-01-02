"""The whole way of an install at a provider without a drive: vps install, then Set up as the app and the page do it (next --set-up).
Only the provider's API and the servers behind ssh are stand-ins (reinstall_world.py)."""
import json
import os
import unittest
from unittest import mock

from kiwiserver import cli, config, fleetstate, install, luks, reinstall, remote, setup, util
from reinstall_world import KEY, World


class TestWay(unittest.TestCase):
    def setUp(self):
        self.w = World(self)
        self.enterContext(mock.patch.object(remote, "_answers", return_value=True))
        self.enterContext(mock.patch.object(remote, "speaks_ssh", return_value=False))

    def installed(self, rc=0):
        self.w.media()
        got, said = self.w.run("vps", "install", "NET", "gate", "--yes")
        self.assertEqual(got, rc, said)
        return said

    def state(self):
        (r,) = fleetstate.read(self.w.d)["server_installs"].values()
        return r

    def test_the_copy_holds_the_image_until_the_installer_starts(self):
        import kiwi_test
        iso = os.path.join(self.w.d, "output", "gate", "gate.iso")
        copy, ssh = reinstall._copy, reinstall._ssh

        def send(*args):
            kiwi_test.check_media_lock(self, iso, True)
            return copy(*args)

        def start(*args, **kw):
            if kw.get("stdin"):
                kiwi_test.check_media_lock(self, iso, False)
            return ssh(*args, **kw)

        with mock.patch.object(reinstall, "_copy", send), mock.patch.object(reinstall, "_ssh", start):
            self.installed()

    def test_installed_and_proven(self):
        num = None
        util.write_text(os.path.join(self.w.d, "secrets", "known_hosts"), "%s %s\nvpn.example.test %s\n192.0.2.9 %s\n" % (
            self.w.address, self.w.old[0], self.w.old[0], self.w.other[0]), 0o600)
        said = self.installed()
        self.assertIn("its SSH host key is proven and on record", said)
        rec = reinstall.record(self.w.host)
        self.assertEqual((rec["stage"], rec["once"], rec["server"], rec["keys"], "made" in rec), ("proven", True, "hetzner:7", self.w.own, False))
        self.assertEqual((self.state()["pending"], self.state()["first"], reinstall.media_number(self.w.host)), (False, True, ""))
        known = util.read_text(os.path.join(self.w.d, "secrets", "known_hosts")).splitlines()
        for name in (self.w.address, "vpn.example.test", "gate.example.test"):
            self.assertEqual([ln.partition(" ")[2] for ln in known if ln.startswith(name + " ")], self.w.own)
        self.assertIn("192.0.2.9 " + self.w.other[0], known)
        # Neither the number nor the one-time password went to the provider or was said.
        num = rec["number"]
        self.assertNotIn(num, said)
        self.assertNotIn(luks.one_time_key(self.w.host), said + json.dumps(self.w.sent()))

    def set_up(self):
        self.w.sent()
        return self.w.run("next", "NET", "gate", "--set-up", "--yes")

    def test_another_server_takes_the_address(self):
        self.installed()
        for keys in (self.w.other, self.w.other[1:2], self.w.other[2:], self.w.old[:1]):    # (one key of another type is not a new one)
            for address in ("vpn.example.test", self.w.address):
                self.w.at(address, keys, "cd" * 32)
            rc, said = self.set_up()
            self.assertNotEqual(rc, 0, said)
            self.assertEqual(self.w.sent(), [], said)
            self.assertIn("is not gate: it has another SSH host key than the one proven at its install. Nothing was sent to it.", said)
        # The page names another address, a name of its own: the proven key counts there too.
        self.w.at("fresh.example.test", self.w.other)
        rc, said = self.w.run("next", "NET", "gate", "--set-up", "--yes", "--at", "fresh.example.test")
        self.assertEqual((rc != 0, self.w.sent()), (True, []), said)

    def test_the_right_one_is_set_up(self):
        self.installed()
        self.w.at("vpn.example.test", self.w.own)
        with mock.patch.object(luks, "swap", side_effect=util.KiwiError("far enough")) as swap:
            rc, said = self.set_up()
        self.assertEqual((rc, swap.call_count), (1, 1), said)
        self.assertEqual({a for a, _c, _d in self.w.sent()}, {"vpn.example.test"})

    def test_the_proof_that_did_not_come(self):
        """Somebody else answers from the first moment on: nothing is over, nothing goes there, and Set up can still get the proof."""
        real = self.w.ask

        def ask(do, made, **args):
            got = real(do, made, **args)
            if do == "power" and args.get("on"):
                self.w.at(self.w.address, self.w.other, "cd" * 32)
            return got
        with mock.patch.object(self.w, "ask", ask), mock.patch.object(reinstall, "SYSTEM_WAIT", -1):
            said = self.installed(1)
        self.assertIn("Server 7 at Hetzner Cloud is installed, and its SSH host key is not proven yet. It costs money until you delete it there. "
                      "Set up tries again and erases nothing.", said)
        self.assertEqual((self.state()["pending"], reinstall.record(self.w.host)["stage"]), (True, "installed"))
        self.w.at("vpn.example.test", self.w.other, "cd" * 32)
        rc, said = self.set_up()
        self.assertEqual({c for _a, c, _d in self.w.sent()}, {"cat /run/kiwi-proof /etc/ssh/ssh_host_*_key.pub"}, said)
        self.assertIn("is not gate: its SSH host key is not proven. Nothing was sent to it.", said)
        for command in (["status", "NET"], ["ssh", "NET", "gate", "true"], ["unlock", "NET", "gate", "--manual"], ["logs", "NET", "gate"]):
            self.w.run(*command)
            self.assertEqual(self.w.sent(), [], command)
        self.w.at("vpn.example.test", self.w.own, reinstall.record(self.w.host)["number"])
        with mock.patch.object(luks, "swap", side_effect=util.KiwiError("far enough")) as swap:
            self.set_up()
        self.assertEqual((swap.call_count, self.state()["pending"], reinstall.record(self.w.host)["stage"]), (1, False, "proven"))

    def test_a_record_that_is_gone_or_broken_stops_everything(self):
        self.installed()
        self.w.at("vpn.example.test", self.w.own)
        path = os.path.join(self.w.d, "secrets", "first-login", "gate")
        good = json.loads(util.read_text(path))
        for bad, words in (("", "cannot be read"), ("[]", "cannot be read"), (json.dumps(dict(good, keys=[])), "cannot be read"),
                           (json.dumps(dict(good, number="")), "cannot be read"), (None, "is gone")):
            os.remove(path) if bad is None else util.write_text(path, bad)
            rc, said = self.set_up()
            self.assertEqual((rc, self.w.sent()), (1, []), said)
            self.assertIn("the record of its install " + words, said)

    def test_the_provider_refused_and_the_server_before_still_runs(self):
        util.write_text(os.path.join(self.w.d, "secrets", "known_hosts"), "vpn.example.test %s\n" % self.w.old[0], 0o600)
        self.w.at("vpn.example.test", self.w.old)
        self.w.fails["reinstall"] = "no answer"
        said = self.installed(1)
        self.assertIn("may be erased already", said)
        self.assertEqual(reinstall.record(self.w.host)["stage"], "erasing")
        with mock.patch.object(luks, "swap", side_effect=util.KiwiError("far enough")) as swap:
            rc, said = self.set_up()
        self.assertIn("was not erased", said)
        self.assertEqual((swap.call_count, reinstall.record(self.w.host), "first" in self.state()), (1, {}, False))

    def test_nothing_is_erased(self):
        """What the provider's newest answer or the settings say, found before the erase and before the record is written."""
        for change, more, words in (
                ({"arch": "ARM64"}, "", "no x86-64 processor (ARM64)"), ({"memory_mb": 2048}, "", "2048 MB of memory"),
                ({"memory_mb": 2048}, "\n    encryption: false", "2048 MB of memory"),
                ({"addresses": ["10.0.0.7"]}, "", "no public IP address"),
                ({"disks": [{"name": "a"}, {"name": "b"}]}, "", "has 2 disks (a, b)"),
                ({}, "\n    install: { on_done: reboot }", "install.on_done says reboot"),
                ({}, "no key", "has no SSH key"),
                ({"network": {"address": "5.75.128.7/24", "gateway": "5.75.128.1"}}, "", "no DHCP"),
                ({"network": {"address": "5.75.128.7/24", "gateway": "5.75.128.1"}},
                 "\n    network: { dhcp: false, address: 5.75.128.8/24, gateway: 5.75.128.1 }", "say 5.75.128.8/24 and 5.75.128.1")):
            for late in (False, True):
                with self.subTest(words=words, late=late):
                    w = World(self, more=more if more != "no key" else "")
                    if more == "no key":
                        util.write_text(w.path, util.read_text(w.path).replace('ssh_keys: ["%s"]' % KEY, "password: long-enough"))
                    if late and not change:
                        continue
                    w.media()
                    real = w.ask
                    if late:        # the provider says so only at the last look
                        def ask(do, made, w=w, change=change, real=real, **args):
                            if len([d for d in w.asked if d == "find"]) >= 2:
                                w.server.update(change)
                            return real(do, made, **args)
                        w.ask = ask
                    else:
                        w.server.update(change)
                    rc, said = w.run("vps", "install", "NET", "gate", "--yes")
                    self.assertEqual(rc, 1, said)
                    self.assertIn(words, said)
                    self.assertIn("Nothing was erased.", said)
                    self.assertNotIn("reinstall", w.asked)
                    self.assertEqual((w.sent(), reinstall.record(w.host), bool(reinstall.media_number(w.host))), ([], {}, True))
        w = World(self)
        w.media()
        w.fails["reinstall_ready"] = "The server is protected, so nothing was erased."
        self.assertIn("protected", w.run("vps", "install", "NET", "gate", "--yes")[1])
        self.assertNotIn("reinstall", w.asked)

    def test_media_that_lack_what_this_install_needs(self):
        w = self.w
        w.media()
        iso = os.path.join(w.d, "output", "gate", "gate.iso")
        rec = install.built(iso)
        self.assertTrue(install.matches(w.host, rec))
        self.assertEqual((rec["first"]["on_done"], "first" in install.disks(w.host)), ("poweroff", False))

        def refused():
            rc, said = w.run("vps", "install", "NET", "gate", "--yes")
            self.assertEqual((rc, "reinstall" in w.asked), (1, False), said)
            self.assertIn("Build it again", said)
        for lost in (reinstall._path(w.host, media=True), luks.once_file(w.host)):
            text = util.read_text(lost)
            os.remove(lost)
            refused()
            util.write_text(lost, text)
        fleet = util.read_text(w.path)
        for a, b in (("disk: auto", "disk: auto\n    encryption: false"), ("disk: auto", "disk: auto\n    install: { on_done: reboot }"),
                     ("user: core", "user: bob"), ("disk: auto", "disk: auto\n    network: { dhcp: false, address: 5.75.128.7/24, gateway: 5.75.128.1 }")):
            util.write_text(w.path, fleet.replace(a, b))
            self.assertFalse(install.matches(w.host, rec), b)
        util.write_text(w.path, fleet.replace("provider: hetzner", "provider: netcup"))         # with its one-time password on /boot
        self.assertFalse(install.matches(w.host, rec))
        util.write_text(w.path, fleet)
        self.assertTrue(install.matches(w.host, rec))
        util.write_text(iso + ".install", json.dumps({k: v for k, v in json.loads(util.read_text(iso + ".install")).items() if k != "first"}))
        refused()       # media from before, or made for another provider

    def test_cut_off_while_the_record_is_written(self):
        self.w.media()
        num = reinstall.media_number(self.w.host)
        with mock.patch.object(fleetstate, "change", side_effect=[mock.DEFAULT, OSError("disk full")], wraps=fleetstate.change):
            rc, said = self.w.run("vps", "install", "NET", "gate", "--yes")
        self.assertEqual((rc, "reinstall" in self.w.asked, reinstall.record(self.w.host), reinstall.media_number(self.w.host)), (1, False, {}, num), said)

    def test_what_costs_money_besides(self):
        def ask(do, made, real=self.w.ask, **args):
            if do == "reinstall":
                made("volume 4711")
                raise util.KiwiError("lost")
            return real(do, made, **args)
        with mock.patch.object(self.w, "ask", ask):
            said = self.installed(1)
        self.assertIn("The new volume 4711 may be left over from this install and costs money too.", said)
        self.assertEqual(reinstall.record(self.w.host)["made"], "volume 4711")

    def test_an_address_without_dhcp_goes_into_the_settings_before_the_media(self):
        self.w.server["network"] = {"address": "5.75.128.7/24", "gateway": "5.75.128.1", "dns": ["8.8.8.8"]}
        made = []
        with mock.patch.object(remote, "_answers", return_value=False), \
                mock.patch.object(cli, "cmd_build", side_effect=lambda a: made.append(self.w.host.static_network()) or self.w.media()):
            rc, said = self.w.run("next", "NET", "gate", "--yes")
        self.assertEqual(rc, 0, said)
        self.assertEqual([(m["address"], m["gateway"], m["dns"]) for m in made], [("5.75.128.7/24", "5.75.128.1", ["8.8.8.8"])])
        self.assertIn("its settings have its address 5.75.128.7/24", said)
        self.assertEqual(reinstall.record(self.w.host)["stage"], "proven")

    def test_the_question_comes_after_the_checks(self):
        self.w.server["arch"] = "ARM64"
        with mock.patch.object(remote, "_answers", return_value=False), mock.patch.object(cli, "cmd_build") as build:
            rc, said = self.w.run("next", "NET", "gate", "--yes")
        self.assertEqual((rc, build.call_count), (1, 0), said)
        self.assertNotIn("EVERYTHING", said)

    def test_a_machine_that_leaves_takes_it_along(self):
        spare, folder = config.Fleet.load(self.w.path).hosts["spare"], os.path.join(self.w.d, "secrets", "first-login")
        reinstall.make_number(spare)
        fleetstate.change(self.w.d, lambda state: state.setdefault("server_installs", {}).update({"hetzner:9": {
            "name": "spare", "key": "k", "media": "m", "target": "coreos", "pending": False}}))
        reinstall.begin(spare, "hetzner:9", True, lambda: fleetstate.change(
            self.w.d, lambda state: state["server_installs"]["hetzner:9"].update(first=True)))
        reinstall.make_number(spare)
        self.assertEqual(sorted(os.listdir(folder)), ["spare", "spare.media"])
        rc, said = self.w.run("remove", "NET", "spare", "--yes")
        self.assertEqual((rc, os.listdir(folder)), (0, []), said)
        self.assertEqual(reinstall.record(spare), {})           # a new machine of that name waits for no proof

    def test_no_run_waits_for_the_first_apply(self):
        self.installed()
        self.w.sent()
        rc, said = self.w.run("apply", "NET", "gate", "--no-run")
        self.assertEqual((rc, self.w.sent()), (1, []), said)
        self.assertIn("without --no-run", said)


class TestAddedLater(unittest.TestCase):
    def test_a_master_can_be_installed_as_it_is_added(self):
        """It had no disk, so `build` refused, and one that runs CoreOS kept a block of Debian's settings."""
        import tempfile
        from kiwiserver import control
        for provider, target in (("hetzner", "coreos"), ("netcup", "debian")):
            d = self.enterContext(tempfile.TemporaryDirectory())
            path, login = os.path.join(d, "fleet.yaml"), os.path.join(d, "login")
            util.write_text(path, """defaults: { domain: example.test, admin: { user: core, ssh_keys: ["%s"] } }
hosts:
  plum:
    role: node
    target: ucore
    disk: auto
    network: { dhcp: false, address: 192.168.1.5/24, gateway: 192.168.1.1 }
    node: { preset: minimal, vpn: false }
""" % KEY)
            util.write_text(login, "{}")
            c = control.Control(path)
            with mock.patch.object(c, "_hoster_pick", return_value=(login, {"id": "7", "address": "5.75.128.7"})), mock.patch.object(c, "_sync_store"), \
                    mock.patch.object(c, "save_fleet"), mock.patch.object(c, "fleet_info"), mock.patch.object(c, "audit"), \
                    mock.patch.object(c, "locked", return_value=False):
                name = c.add_master("", "gate", hoster="x", server="7", way=provider)[0]
            h = config.Fleet.load(path).hosts[name]
            self.assertEqual((h.target, h.cfg["disk"], h.cfg["vps"], h.cfg["unlock"]["ssh"], "debian" in h.overrides),
                             (target, "auto", {"provider": provider, "server": "7"}, True, provider == "netcup"))


if __name__ == "__main__":
    unittest.main()

    def test_a_master_in_ram_has_no_disk_to_unlock(self):
        import tempfile
        d = self.enterContext(tempfile.TemporaryDirectory())
        for provider in ("hetzner", "netcup"):
            path = os.path.join(d, provider + ".yaml")
            util.write_text(path, "defaults: { domain: example.test }\nhosts:\n")
            setup.add_host(path, "gate", "master", target="coreos-ram", provider=provider)
            self.assertNotIn("unlock", util.read_text(path))
