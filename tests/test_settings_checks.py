"""Settings read from a fleet file and the commands that write or show them."""
import ast
import json
import os
import re
import unittest
from unittest import mock

import yaml

import test_kiwiserver as server
from kiwiserver import access, backup, certs, cli, config, ddns, form, luks, recovery, remote, roles, setup, ui, unlock, util
from kiwiserver.util import KiwiError


class Settings(server.Base):
    run_cli = server.TestCli.run_cli
    luks_file = server.TestManage.luks_file
    luks_apply = server.TestManage.luks_apply
    ONCE = server.TestManage.ONCE

    def test_network_label(self):
        data = {"defaults": self.base_defaults(), "hosts": {"fig": {}}}
        found = form.groups({}, [], data)
        machine = next(g for g in found if g["id"] == "base:Machine")
        labels = {f["name"]: f["label"] for f in machine["fields"]}
        domain = next(f for f in machine["fields"] if f["name"] == "domain")
        self.assertIn(".internal is reserved for private networks.", domain["help"])
        self.assertEqual((labels["network_label"], labels["domain"]), ("Network name", "Domain"))
        self.assertFalse(any(f["name"] == "network_label" for g in form.groups({}, [], data, "fig") for f in g["fields"]))
        for text in ('家 < & " 🥝', "🥝" * 40, "x", ""):
            typed = "  " + text + "  "
            changes, wrong = form.changes(found, {"network_label": typed})
            self.assertEqual((changes, wrong), ({("network_label",): text} if text else {}, {}))
            fleet = self.fleet(dict(data, defaults=self.base_defaults(network_label=typed)))
            self.assertEqual(fleet.network_label, text)
            self.assertNotIn("network_label", fleet.hosts["fig"].cfg)
            if "🥝" in text:
                self.assertNotIn(text, self.render(fleet, "fig"))
            self.assertFalse(fleet.errors)
            self.assertFalse(config.unknown_keys(fleet.defaults_raw, self.roles, "defaults"))
        for bad in ("x" * 41, "a\nb", "a\r", "\tname", "a\x00b", "a\x7fb", "a\x85b", "a\u2028b", "a\u2029b"):
            self.assertIn("network_label", form.changes(found, {"network_label": bad})[1])
            fleet = self.fleet(dict(data, defaults=self.base_defaults(network_label=bad)))
            self.assertIn("network_label", " ".join(fleet.errors))
            self.assertEqual(fleet.network_label, "")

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
        rc, out, err = self.run_cli("validate", f.path, "--porcelain")
        self.assertEqual(rc, 0, out + err)
        warnings = " ".join(json.loads(out)["warnings"])
        for what in ("defaults.install", "xyz", "fig.notify", "web_hook", "armbian.passphrase", "one-time"):
            self.assertIn(what, warnings)
        self.assertIn("first apply puts armbian.passphrase in its place", warnings)
        self.assertNotIn(board["passphrase"], out + err)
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

    def test_validate_reports_bad_notify_in_both_forms_and_backup_still_takes_it(self):
        f = self.fleet({"defaults": self.base_defaults(notify="wrong"), "hosts": {"fig": {}}})
        for flags in ((), ("--porcelain",)):
            rc, out, err = self.run_cli("validate", f.path, *flags)
            self.assertNotEqual(rc, 0)
            self.assertIn("defaults.notify", " ".join(json.loads(out)["errors"]) if flags else err)
        self.assertIn((f.path, "fleet.yaml"), backup.fleet_files(f))
        with self.assertRaisesRegex(KiwiError, "defaults.notify"):
            cli.notify_config(f)

    def test_show_masks_notifications_and_the_standbys_own_settings(self):
        notify = {"mail": {"password": "mail-secret"}, "ntfy": {"token": "token-secret"}, "team": {"ntfy_token": "team-secret"}}
        spare = {"endpoint": "203.0.113.8", "master": {"dns": {"pihole_password": "dns-secret"},
                 "vpn-server": {"wg_password": "vpn-secret"}}, "notify": {"ntfy": {"token": "standby-secret"}}}
        f = self.fleet({"defaults": self.base_defaults(notify=notify), "hosts": {
            "gate": {"role": "master", "master": self.master(), "standby": {"dns": spare}}}})
        self.assertEqual(self.run_cli("validate", f.path)[0], 0)
        self.assertEqual(cli.notify_config(f)["team"]["ntfy_token"], "team-secret")
        for name in ("gate", "dns"):
            for flags in ((), ("--porcelain",)):
                rc, out, err = self.run_cli("show", f.path, name, *flags)
                self.assertEqual(rc, 0, err)
                for secret in ("mail-secret", "token-secret", "team-secret", "dns-secret", "vpn-secret", "standby-secret"):
                    self.assertNotIn(secret, out + err)
                data = json.loads(out) if flags else yaml.safe_load(out)
                cfg = data["config"]
                for block, key in (("mail", "password"), ("ntfy", "token"), ("team", "ntfy_token")):
                    self.assertEqual(cfg["notify"][block][key], "********")
                shown = cfg["standby"]["dns"]["master"] if name == "gate" else data["module_settings"]
                self.assertEqual(shown["dns"]["pihole_password"], "********")
                self.assertIn(shown.get("vpn-server", {}).get("wg_password"), ("********", None))       # (no setting any more: the machine has none)
        self.assertEqual(config.Fleet.load(f.path).hosts["dns"].cfg["notify"]["ntfy"]["token"], "standby-secret")

    def test_show_masks_nested_module_settings_even_in_lists(self):
        value = [[{"dns": [[{"pihole_password": "nested-secret"}]], "notify": {"team": [{"ntfy_token": "nested-secret"}]}}]]
        f = self.fleet({"defaults": self.base_defaults(armbian=value), "hosts": {"fig": {}}})
        for flags in ((), ("--porcelain",)):
            rc, out, err = self.run_cli("show", f.path, "fig", *flags)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("nested-secret", out + err)
            self.assertEqual(yaml.safe_load(out)["config"]["armbian"][0][0]["dns"][0][0]["pihole_password"], "********")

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

    def test_show_masks_a_password_even_in_a_list_of_lists(self):
        f = self.fleet({"defaults": self.base_defaults(armbian=[[{"passphrase": "board-password"}]]), "hosts": {"fig": {}}})
        for flags in ((), ("--porcelain",)):
            rc, out, err = self.run_cli("show", f.path, "fig", *flags)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("board-password", out + err)
            self.assertEqual(yaml.safe_load(out)["config"]["armbian"], [[{"passphrase": "********"}]])

    def test_show_can_explain_an_armbian_list_that_json_cannot_copy(self):
        board = [{"passphrase": "board-password"}]
        board.append(board)         # YAML aliases can refer back to the same list
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"fig": {"target": "armbian", "armbian": board}}})
        for flags in ((), ("--porcelain",)):
            rc, out, err = self.run_cli("show", f.path, "fig", *flags)
            self.assertEqual(rc, 0, err)
            self.assertNotIn("board-password", out + err)
            self.assertIn("armbian", " ".join(yaml.safe_load(out)["errors"]))

    def test_apply_retries_a_boards_volume_key_change(self):
        board = {"board": "rockpi-e", "encrypt": True, "builder": "lime", "passphrase": "in the fleet file", "reencrypt": True}
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"d": {"target": "armbian", "armbian": board}}})
        rc, out, err, calls = self.luks_apply(f, reencrypt_fails=True)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual([s for s, _ in calls], [luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT])
        self.assertEqual(util.read_text(self.luks_file("once")), self.ONCE)
        new = util.read_text(self.luks_file("next"))
        self.assertFalse(os.path.exists(self.luks_file("key")))
        self.assertEqual(calls[0][1].decode().splitlines()[2], board["passphrase"])    # checked on stdin, just like a .key
        self.assertNotIn(board["passphrase"], out + err + calls[0][0] + str(calls[1:]))
        rc, out, err, calls = self.luks_apply(f, state="already /dev/mmcblk0p2", pending=False)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(calls[0][1].decode().splitlines()[:2], [self.ONCE, new])
        self.assertEqual(calls[1], (luks.REENCRYPT_SCRIPT, (new + "\n/dev/mmcblk0p2\n").encode()))
        # then the one of the settings, in place of the one the volume key was changed with
        mine = board["passphrase"]
        self.assertEqual(calls[2], (luks.SWAP_SCRIPT, ("%s\n%s\n\n" % (new, mine)).encode()))
        self.assertIn((unlock.GROW_SCRIPT, (mine + "\n").encode()), calls)
        self.assertEqual(util.read_text(self.luks_file("key")), mine)
        self.assertNotIn(mine, out + err + "".join(s for s, _ in calls))
        for suffix in ("once", "next", "own", "renew"):
            self.assertFalse(os.path.exists(self.luks_file(suffix)))
        rc, out, err, calls = self.luks_apply(f, pending=False)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(any(s in (luks.SWAP_SCRIPT, luks.REENCRYPT_SCRIPT) for s, _ in calls))

    def test_set_up_opens_a_replacement_and_adopts_only_a_fresh_board(self):
        address = "192.168.1.23"
        for target in ("armbian", "debian"):
            block = {"board": "rockpi-e", "encrypt": True, "builder": "lime"} if target == "armbian" else {"encrypt": True}
            f = self.fleet({"defaults": self.base_defaults(), "hosts": {"d": {"target": target, target: block}}})
            util.write_text(self.luks_file("key"), "old disk")
            once = luks.install_key(f.hosts["d"])
            for waiting, installed in ((True, False), (False, False), (True, True), (False, True)):
                calls, main = [], cli.main
                with mock.patch.object(cli, "next_step", return_value=("applied", "")), \
                        mock.patch.object(remote, "speaks_ssh", side_effect=lambda a, p: waiting == (p == 2222)), \
                        mock.patch.object(remote, "_answers", return_value=True), mock.patch.object(cli, "_has_started", return_value=(address, 22, [server.KEY])), \
                        mock.patch.object(remote, "shows_key_from", return_value=installed), mock.patch.object(remote, "run_ok", return_value=False), \
                        mock.patch.object(cli, "main", side_effect=lambda argv: calls.append(argv) or 0):
                    self.assertEqual(main(["next", f.path, "d", "--yes", "--set-up", "--at", address]), 0)
                adopt = target == "armbian" and not installed
                self.assertEqual([c[0] for c in calls], (["unlock"] if waiting else []) + ["adopt" if adopt else "apply"])
                self.assertIn(("root@" if adopt else "core@") + address, calls[-1])
                self.assertEqual((luks.current_key(f.hosts["d"]), luks.one_time_key(f.hosts["d"])), ("old disk", once))

    def test_set_up_also_finds_the_debian_installer_with_a_supplied_password(self):
        h = server.TestManage.luks_host(self, passphrase="new disk").hosts["d"]
        util.write_text(luks.key_file(h), "old disk")
        cli.debian_t.preseed(h, "test")
        main, calls = cli.main, []
        with mock.patch.object(cli, "next_step", return_value=("applied", "")), \
                mock.patch.object(remote, "speaks_ssh", side_effect=lambda a, p: p == 2222), \
                mock.patch.object(remote, "_answers", return_value=False), mock.patch.object(cli, "_has_started", return_value=False), \
                mock.patch.object(cli, "main", side_effect=lambda argv: calls.append(argv) or 0):
            self.assertEqual(main(["next", h.fleet.path, "d", "--yes", "--set-up", "--at", "192.168.1.23"]), 0)
        self.assertEqual(calls, [["unlock", h.fleet.path, "d", "--manual", "--address", "192.168.1.23"]])

    def test_no_run_warns_and_still_uploads_the_role(self):
        f = self.fleet({"defaults": self.base_defaults(), "hosts": {"d": {"target": "debian", "debian": {"encrypt": True}}}})
        rc, out, err, calls = self.luks_apply(f, flags=("--no-run",))
        self.assertEqual(rc, 0, out + err)
        self.assertIn("--no-run", err)
        self.assertIn("one-time LUKS password", err)
        self.assertNotIn(self.ONCE, out + err)
        self.assertTrue(server.TestManage.sent_role(self, calls))
        self.assertFalse(any(s == luks.SWAP_SCRIPT for s, _ in calls))
        self.assertEqual(util.read_text(self.luks_file("once")), self.ONCE)

    def test_a_masters_address_is_trimmed_before_discovery_and_use(self):
        for source in ("defaults", "host"):
            name, written = "vpn.example.org", " \tvpn.example.org  "
            block = self.master(modules=["vpn-server", "tang"], tang={"rings": {"house": 8123}}, **{"vpn-server": {"wg_host": written}})
            f = self.fleet({"defaults": self.base_defaults(master=block if source == "defaults" else {}),
                            "hosts": {"gate": {"role": "master", "master": block if source == "host" else {}}}})
            h = f.hosts["gate"]
            rings = unlock.ring_servers(f, lambda m: roles.resolve_settings(self.roles[m.role], m, self.ms))
            self.assertIn("house", rings)
            self.assertEqual(h.module_settings["vpn-server"]["wg_host"], name)
            self.assertEqual(h.cfg["master"]["vpn-server"]["wg_host"], name)
            self.assertEqual(remote.public_address(h), name)
            self.assertTrue(ddns.is_name(written))
            resolve, update = mock.Mock(return_value="192.0.2.1"), mock.Mock(return_value=(200, "ok"))
            with mock.patch.object(ddns, "template", return_value="https://dns.example/{name}"):
                ddns.point(f, written, "192.0.2.2", opener=update, resolve=resolve)
            resolve.assert_called_once_with(name)
            update.assert_called_once_with("https://dns.example/" + name)
            self.assertEqual(self.run_cli("validate", f.path)[0], 0)
            data = yaml.safe_load(util.read_text(f.path))
            self.assertEqual((data["defaults"] if source == "defaults" else data["hosts"]["gate"])["master"]["vpn-server"]["wg_host"], written)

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
        for address in ("", "   ", "<its public address or name>", "vpn. example.org"):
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

    def test_recovery_does_not_take_an_instruction_for_a_dns_name(self):
        for address, name, ready in (("<its public address or name>", False, False), ("", False, None),
                                     ("203.0.113.7", False, False), ("vpn.example.org", True, True)):
            with self.subTest(address=address):
                master = self.master(**{"vpn-server": {"wg_host": address}})
                fleet = self.fleet({"defaults": self.base_defaults(), "hosts": {"gate": {"role": "master", "master": master}}})
                self.assertEqual(ddns.is_name(address), name)
                checks = recovery.endpoint_check(fleet, self.roles, fleet.hosts["gate"])
                self.assertIs(checks[0]["ok"] if checks else None, ready)
                if address.startswith("<"):
                    self.assertIn("wg_host", checks[0]["fix"])

    def test_new_group_names_are_whole_words(self):
        for name in (None, ""):
            self.assertEqual(access.change_argv({"who": []}, {}, new=name), [])
        for name in (123, 0, [], "apps\n", "ok\n", "-a", "a" * 32):
            with self.subTest(name=name):
                with self.assertRaisesRegex(KiwiError, "31"):
                    access.change({}, name, [], "home", "10.8.0.0/16", new=True)
                with self.assertRaisesRegex(KiwiError, "31"):
                    access.change_argv({"who": []}, {}, new=name)
        self.assertFalse(access.name_problem("9" + "-x" * 15))

    def test_a_line_end_in_an_existing_lan_name_is_reported_without_losing_the_group(self):
        lan = {"guests\n": {"subnet": "192.168.44.0/24", "reach": ["apps"]}}
        f = self.fleet({"defaults": self.base_defaults(lan={"groups": lan}), "hosts": {"fig": {}}})
        self.assertEqual(f.errors, [])
        self.assertEqual(f.defaults["lan"]["groups"], lan)
        self.assertEqual(len([w for w in f.warnings if "guests\\n" in w]), 1)
        self.assertTrue(access.name_problem("guests\n"))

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

    def test_the_settings_form_checks_only_new_vpn_group_names(self):
        from test_app_changes import schema
        path = ("master", "vpn-server", "groups")
        for name in access.RESERVED:
            row = {"subnet": "10.8.7.0/24", "reach": ["apps"]}
            data = {"defaults": {"master": {"vpn-server": {"groups": {name: row}}}}, "hosts": {"gate": {"role": "master"}}}
            found = form.groups(schema(), list(config.TARGETS), data, "gate")
            changed = {name: dict(row, peers=False)}
            self.assertEqual(form.changes(found, {".".join(path): yaml.safe_dump(changed)}), ({path: changed}, {}))
            for old, new in (("family", name), (name, name), (name, "family"), (name, None)):
                data = {"hosts": {"gate": {"role": "master", "master": self.master(**{"vpn-server": {"groups": {old: row}}})}}}
                found = form.groups(schema(), list(config.TARGETS), data, "gate")
                groups = {new: dict(row, peers=False)} if new else {}
                changes, wrong = form.changes(found, {".".join(path): yaml.safe_dump(groups)})
                if old == "family":
                    self.assertIn("access rules", wrong[".".join(path)])
                    self.assertFalse(changes)
                else:
                    self.assertFalse(wrong)
                    self.assertEqual(changes[path], groups or None)    # no groups left: remove the override

    def test_kiwi_server_checks_a_new_name_before_renaming_a_group(self):
        # Run the dialog's Save with stand-ins for the widgets, as in test_silent_control_node.
        path = os.path.join(server.ROOT, "gui", "kiwi-server-gui")
        tree = ast.parse(util.read_text(path))
        dialog = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "group_dialog")
        gtk, adw, editor, save = mock.Mock(), mock.Mock(), mock.Mock(), mock.Mock()
        env = dict(Gtk=gtk, Adw=adw, help_button=mock.Mock(), accessmod=access, re=re)
        exec(compile(ast.Module(body=[dialog], type_ignores=[]), path, "exec"), env)

        def edit(old, new):
            adw.EntryRow.side_effect = lambda title, text: mock.Mock(get_text=lambda: new if title == "Name" else text)
            env["group_dialog"](editor, groups, old, save)
            gtk.Button.return_value.connect.call_args.args[1]()
        for name in access.RESERVED:
            groups = {"family": {"subnet": "10.8.7.0/24", "reach": ["apps"], "exit": "gate-b"}}
            save.reset_mock()
            edit(None, name)
            edit("family", name)
            edit(None, "9guests")
            save.assert_not_called()
            self.assertEqual(list(groups), ["family"])
            groups[name] = groups.pop("family")
            edit(name, name)
            edit(name, "family")
            self.assertEqual(save.call_count, 2)
            self.assertEqual(groups["family"]["exit"], "gate-b")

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
