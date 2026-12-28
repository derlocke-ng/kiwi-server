"""Settings read from a fleet file and the commands that write or show them."""
import json
import os
import unittest

import yaml

import test_kiwiserver as server
from kiwiserver import access, certs, cli, config, form, luks, setup, ui, unlock, util
from kiwiserver.util import KiwiError


class Settings(server.Base):
    run_cli = server.TestCli.run_cli
    luks_file = server.TestManage.luks_file
    luks_apply = server.TestManage.luks_apply
    ONCE = server.TestManage.ONCE

    def test_unknown_settings_warn_where_written(self):
        f = self.fleet({"defaults": self.base_defaults(install={"on_don": False}, recovery={"old_data_day": None}),
                        "hosts": {"gate": {"role": "master", "master": self.master(), "notify": {"web_hook": {}},
                                           "standby": {"spare": {"endpoint": "203.0.113.8", "lan": {"xyz": None}}}}}})
        rc, out, err = self.run_cli("validate", f.path, "--porcelain")
        self.assertEqual(rc, 0, out + err)
        got = json.loads(out)
        self.assertEqual(got["errors"], [])
        for where, bad, near in (("defaults.install", "on_don", "on_done"), ("defaults.recovery", "old_data_day", "old_data_days"),
                                 ("gate.notify", "web_hook", "webhook"), ("spare.lan", "xyz", "groups")):
            warnings = [w for w in got["warnings"] if bad in w]
            self.assertEqual(len(warnings), 1, got)
            self.assertIn(where, warnings[0])
            self.assertIn(near, warnings[0])
        self.assertEqual(self.run_cli("validate", f.path, "spare")[0], 0)

    def test_a_warning_does_not_stop_a_boards_preview(self):
        board = {"board": "rockpi-e", "encrypt": True, "builder": "lime", "passphrase": "only-in-the-file"}
        f = self.fleet({"defaults": self.base_defaults(install={"xyz": False}),
                        "hosts": {"fig": {"target": "armbian", "armbian": board, "notify": {"web_hook": None}}}})
        rc, out, err = self.run_cli("preview", f.path, "fig", "--porcelain")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(json.loads(out)["hosts"], [{"host": "fig", "stack": False}])
        self.assertNotIn(board["passphrase"], out + err)

    def test_a_word_in_place_of_the_network_settings_is_explained(self):
        for key in ("install", "recovery", "notify", "lan"):
            with self.subTest(key=key):
                path = os.path.join(self.tmp, "fleet.yaml")
                util.write_text(path, yaml.safe_dump({"defaults": self.base_defaults(**{key: "wrong"}), "hosts": {"fig": {}}}))
                rc, out, err = self.run_cli("validate", path)
                self.assertNotEqual(rc, 0)
                self.assertIn("defaults." + key, err)
                self.assertIn("mapping", err)

    def test_a_standby_has_its_own_mac(self):
        primary = {"role": "master", "mac": "aa:bb:cc:dd:ee:ff", "network": {"mac": "00:11:22:33:44:55"},
                   "standby": {"spare": {"endpoint": "203.0.113.8"}}}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": primary}})
        self.assertIn("unknown key 'mac'", " ".join(f.hosts["gate"].validate(self.roles)))
        self.assertEqual(f.hosts["spare"].validate(self.roles), [])
        self.assertNotIn("mac", f.hosts["spare"].cfg)
        self.assertEqual(f.hosts["spare"].cfg["network"]["mac"], "")

    def test_show_with_no_armbian_settings(self):
        for target in ("debian", "armbian"):
            for value in (None, False, "wrong", ["wrong"], [{"passphrase": "wrong-place"}]):
                with self.subTest(target=target, value=value):
                    f = self.fleet({"defaults": self.base_defaults(), "hosts": {"a": {"target": target, "armbian": value}}})
                    for flags in ((), ("--porcelain",)):
                        rc, out, err = self.run_cli("show", f.path, "a", *flags)
                        self.assertEqual(rc, 0, err)
                        got = json.loads(out) if flags else yaml.safe_load(out)
                        self.assertNotIn("wrong-place", out + err)
                        self.assertEqual(got["config"]["armbian"], [{"passphrase": "********"}] if value == [{"passphrase": "wrong-place"}] else value)
                        self.assertEqual(bool(got["errors"]), target == "armbian")

    def test_show_masks_the_standbys_passwords_too(self):
        spare = {"endpoint": "203.0.113.8", "target": "armbian", "armbian": {"board": "odroidn2", "encrypt": True,
                 "builder": "lime", "passphrase": "board-password"}, "debian": {"passphrase": "other-password"}}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {
            "gate": {"role": "master", "master": self.master(), "standby": {"passphrase": spare}}}})
        for name in ("gate", "passphrase"):      # a machine can itself be called passphrase
            for flags in ((), ("--porcelain",)):
                rc, out, err = self.run_cli("show", f.path, name, *flags)
                self.assertEqual(rc, 0, err)
                cfg = (json.loads(out) if flags else yaml.safe_load(out))["config"]
                shown = cfg["standby"]["passphrase"] if name == "gate" else cfg
                for target in ("debian", "armbian"):
                    self.assertNotIn(spare[target]["passphrase"], out + err)
                    self.assertEqual(shown[target]["passphrase"], "********")
        self.assertEqual(config.Fleet.load(f.path).hosts["passphrase"].cfg["armbian"]["passphrase"], "board-password")

    def test_apply_retries_a_boards_volume_key_change(self):
        board = {"board": "rockpi-e", "encrypt": True, "builder": "lime", "passphrase": "in the fleet file", "reencrypt": True}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"d": {"target": "armbian", "armbian": board}}})
        rc, out, err, calls = self.luks_apply(f, reencrypt_fails=True)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual([s for s, _ in calls], [luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT])
        self.assertEqual(util.read_text(self.luks_file("once")), self.ONCE)
        new = util.read_text(self.luks_file("next"))
        self.assertFalse(os.path.exists(self.luks_file("key")))
        self.assertNotIn(board["passphrase"], out + err + str(calls))
        rc, out, err, calls = self.luks_apply(f, state="already /dev/mmcblk0p2", pending=False)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(calls[0][1].decode().splitlines()[:2], [self.ONCE, new])
        self.assertEqual(calls[1], (luks.REENCRYPT_SCRIPT, (new + "\n/dev/mmcblk0p2\n").encode()))
        self.assertIn((unlock.GROW_SCRIPT, (new + "\n").encode()), calls)
        self.assertEqual(util.read_text(self.luks_file("key")), new)
        for suffix in ("once", "next"):
            self.assertFalse(os.path.exists(self.luks_file(suffix)))
        rc, out, err, calls = self.luks_apply(f, pending=False)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(any(s in (luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT) for s, _ in calls))

    def test_a_masters_address_is_one_string(self):
        for address in ("123", "yes", "2001:db8::1", "vpn.example, wg_port: 42", 'a } # "b"\nc', "  vpn.example.org  ", "  "):
            with self.subTest(address=address):
                f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {}}})
                setup.add_host(f.path, "gate", "master", address=address)
                hosts = yaml.safe_load(util.read_text(f.path))["hosts"]
                self.assertEqual(hosts["gate"]["master"]["vpn-server"], {"wg_host": address.strip()})
                self.assertEqual(hosts["fig"], {})

    def test_add_says_what_to_do_with_a_blank_address(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}}})
        before = yaml.safe_load(util.read_text(f.path))
        rc, out, err = self.run_cli("add", f.path, "master", "pear", "--address", "   ")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("wg_host", out + err)
        self.assertEqual(self.run_cli("validate", f.path)[0], cli.EXIT_INVALID)
        setup.remove_host(f.path, "pear")
        self.assertEqual(yaml.safe_load(util.read_text(f.path)), before)

    def test_a_missing_endpoint_can_be_set(self):
        for address in ("", "   ", "<its public address or name>"):
            with self.subTest(address=address):
                defaults = self.base_defaults(master={"vpn-server": {"wg_host": "other.example.org"}})
                f = self.fleet({"defaults": defaults, "hosts": {"gate": {"role": "master", "master":
                                {"modules": ["vpn-server"], "vpn-server": {"wg_host": address}}}}})
                for cmd in ("validate", "render"):
                    rc, out, err = self.run_cli(cmd, f.path)
                    self.assertEqual(rc, cli.EXIT_INVALID, out + err)
                    self.assertIn("wg_host", err)
                doc = form.Doc.parse(util.read_text(f.path))
                doc.apply("gate", {"master.vpn-server.wg_host": "vpn.example.org"})
                util.write_text(f.path, doc.dump())
                rc, out, err = self.run_cli("validate", f.path)
                self.assertEqual(rc, 0, out + err)

    def test_new_group_names_are_whole_words(self):
        for name in (123, 0, [], "apps\n", "ok\n", "-a", "a" * 32):
            with self.subTest(name=name):
                with self.assertRaisesRegex(KiwiError, "31"):
                    access.change({}, name, [], "home", "10.8.0.0/16", new=True)
                with self.assertRaisesRegex(KiwiError, "31"):
                    access.change_argv({"who": []}, {}, new=name)
        self.assertFalse(access.name_problem("9" + "-x" * 15))

    def test_an_existing_group_keeps_its_name_and_members(self):
        for name in ("apps", "nodes", "all", "nothing"):
            groups = {name: {"subnet": "10.8.7.0/24", "reach": []}}
            rules = {"who": access.view(groups, {}, [], "home", {"phone": "10.8.7.2"})}
            changes = ui.access_changes(rules, {"apps." + name: "on", "internet." + name: "on", "peers." + name: "on"})
            self.assertEqual(access.change_argv(rules, changes), [(name, [name, "--add", "apps"])])
            changed = access.change(groups, name, [], "home", "10.8.0.0/16", add=["apps"])
            row = access.view(changed, {}, [], "home", {"phone": "10.8.7.2"})[0]
            self.assertEqual((row["name"], row["devices"], row["says"]), (name, ["phone"], "every app"))
            master = self.master(**{"vpn-server": {"wg_host": "vpn.example.org", "groups": groups}})
            f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": master}}})
            rc, out, err = self.run_cli("validate", f.path)
            self.assertEqual(rc, 0, out + err)

    def test_a_reserved_lan_name_is_explained_once(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": self.master()}}})
        rc, out, err = self.run_cli("access", f.path, "apps", "--new", "--lan", "192.168.20.0/24")
        self.assertNotEqual(rc, 0, out)
        self.assertIn("access rules", err)
        self.assertNotIn("lan.groups", err)

    @unittest.skipUnless(server.have("openssl"), "openssl not installed")
    def test_each_certificate_can_make_the_first_ca(self):
        for app in ("netboot", "reverse-proxy", "onion"):
            with self.subTest(app=app):
                node = self.node_cloud(modules=["vpn-client", "netboot"] if app == "netboot" else
                                       ["vpn-client", "reverse-proxy", "cloud"] + (["onion"] if app == "onion" else []))
                if app == "onion":
                    # The reverse proxy brings its own certificate, so the onion service asks first.
                    folder = "secrets/ca-reverse-proxy/hosts/fig.kiwi/"
                    node["reverse-proxy"] = {"tls_fullchain": folder + "fullchain.pem", "tls_privkey": folder + "privkey.pem"}
                    node["onion"] = {"services": {"cloud": {}}, "tls": True}
                tls = {"ca_dir": "secrets/ca-" + app, "ca_key": "ecdsa-p256"}
                f = self.fleet({"defaults": self.base_defaults(tls=tls), "hosts": {"fig": {
                    "role": "node", "node": node, "network": {"dhcp": False, "address": "10.81.0.10/24", "gateway": "10.81.0.1"}}}})
                h = f.hosts["fig"]
                r = cli.Renderer(f, self.roles, self.tmp, None, self.ms)
                role = r.prepare(h)
                if app == "netboot":
                    r.fill_netboot(h)
                elif app == "reverse-proxy":
                    r.tls_for(h)
                else:
                    r.bundle(h, role)
                key = os.path.join(r.ca_dir(h), "kiwiCA.key")
                self.assertEqual(certs.key_kind(key, private=True), "ecdsa-p256")
                first = util.read_bytes(key)
                certs.ensure_ca(r.ca_dir(h), key_type="ed25519")
                self.assertEqual(util.read_bytes(key), first)
