"""When Boot SSH is needed, and when an apply may safely remove it."""
import json
from types import SimpleNamespace
from unittest import mock

import test_kiwiserver as t
import test_tang_keys
import test_unlock_set
from kiwiserver import cli, config, tangkeys, targets, ui, unlock, util, windows
from kiwiserver.targets.debian import install as debian


def server(ring, *needs, **settings):
    return {"role": "node", "node": {"modules": ["tang"], "tang": {"rings": {ring: 7500}}},
            "unlock": dict(rings=list(needs), **settings)}


class TestBootSSH(t.Base):
    def check(self, h, on, why):
        self.assertIs(h.cfg["unlock"]["ssh"], on, h.name)
        self.assertEqual(h.boot_ssh_reason, why, h.name)

    def test_control_and_clients_inherit_separately(self):
        data = {"defaults": self.base_defaults(unlock={"rings": ["infra"]}), "hosts": {
            "control": {"role": "node", "node": {"modules": "control"}},
            "client": {}, "alone": {"unlock": {"rings": []}},
            "master": {"role": "master", "standby": {"spare": {}}},
            "pc": {"target": "pc"}, "ram": {"target": "coreos-ram"},
            "plain": {"encryption": False, "unlock": {"rings": []}}}}
        f = config.Fleet("fleet.yaml", data)
        h = f.hosts
        self.check(h["client"], False, "")
        self.check(h["control"], True, "control-node")
        self.check(h["alone"], True, "no-tang")
        for name in ("spare", "pc", "plain", "ram"):
            self.check(h[name], False, "")
        self.assertIsNot(h["control"].cfg["unlock"], h["client"].cfg["unlock"])
        self.assertIsNone(f.defaults["unlock"]["ssh"])
        self.assertNotIn("ssh", data["defaults"]["unlock"])
        planned = windows.from_data(data, self.tmp)
        self.assertIs(planned["client"]["boot_ssh"], False)
        self.assertIs(planned["control"]["boot_ssh"], True)
        # Later invalid settings still get their usual error, even with an unreadable threshold earlier in the file.
        data["hosts"]["client"] = {"unlock": {"threshold": "bad"}}
        data["hosts"]["later"] = {"role": "node", "node": "cloud"}
        with self.assertRaisesRegex(util.KiwiError, "hosts.later.node"):
            self.fleet(data)
        del data["hosts"]["later"]
        self.assertIn("unlock.threshold", " ".join(self.fleet(data).hosts["client"].validate(self.roles)))

    def test_plain_and_ram_servers_can_answer_first_even_without_a_secrets_folder(self):
        data = {"hosts": {"plain": dict(server("one"), encryption=False),
                          "ram": dict(server("two", "three"), target="coreos-ram"),
                          "client": server("three", "one", "two", threshold=2)}}
        for h in self.fleet(data).hosts.values():
            self.check(h, False, "")
        plan = windows.from_data(data)
        self.assertFalse(plan["plain"]["boot_ssh"])
        self.assertFalse(plan["client"]["boot_ssh"])

    def test_an_explicit_off_does_not_break_a_circle(self):
        h = self.fleet({"hosts": {"a": server("one", "two", ssh=False),
                                  "b": server("two", "one")}}).hosts
        self.check(h["a"], False, "set")
        self.check(h["b"], True, "circle")

    def test_a_tunnel_needs_ssh_also_as_the_spare_way(self):
        u = {"rings": ["home", "operator"], "via": {"operator": "http://127.0.0.1:7500"}}
        h = self.fleet({"hosts": {"either": {"unlock": u}, "both": {"unlock": dict(u, threshold=2)},
                                  "outside": {"unlock": {"rings": ["operator"]}}}}).hosts
        self.check(h["either"], True, "tunnel")
        self.check(h["both"], True, "tunnel")
        self.check(h["outside"], False, "")

    def test_a_circle_and_a_machine_waiting_on_it(self):
        hosts = {"a": server("one", "two"), "b": server("two", "one"), "c": server("three", "two")}
        for h in self.fleet({"hosts": hosts}).hosts.values():
            self.check(h, True, "circle")
        hosts["a"]["unlock"]["ssh"] = True
        h = self.fleet({"hosts": hosts}).hosts
        self.check(h["a"], True, "set")
        for name in ("b", "c"):
            self.check(h[name], False, "")

    def test_the_master_that_passes_tang_on_is_part_of_the_circle(self):
        """Two rented masters, their Tang server at home: each is reached through the other one's port forward. Both off at once, and
        neither opened, though the Tang server at home was up all the time. The first one keeps Boot SSH: its own forward is of no
        use to it. Whoever comes after it needs none."""
        def master(name):
            return {"role": "master", "master": {"vpn-server": {"wg_host": name + ".example"}}, "unlock": {"rings": ["home"]}}
        lan = lambda n, **more: dict({"network": {"dhcp": False, "address": "10.1.1.%d/24" % n, "gateway": "10.1.1.1"}}, **more)  # noqa: E731
        hosts = {"fig": master("fig"), "plum": master("plum"), "node": lan(5, **server("home")), "near": lan(6, unlock={"rings": ["home"]}),
                 "away": {"unlock": {"rings": ["home"]}}}
        h = self.fleet({"hosts": hosts}).hosts
        self.check(h["fig"], True, "tunnel")
        for name in ("plum", "near", "away"):
            self.check(h[name], False, "")
        # by hand to its own address: no way at its boot; to the other master's: as if it were filled in
        for at, on in (("plum", True), ("fig", False)):
            hosts["plum"]["unlock"]["via"] = {"home": "http://%s.example:7600" % at}
            self.check(self.fleet({"hosts": hosts}).hosts["plum"], on, "tunnel" if on else "")
        # the forward leads to two machines that open each other: the master in front of them is up, they are not
        only = {"fig": master("fig"), "node": lan(5, **server("home", "two")), "far": server("two", "home")}
        h = self.fleet({"hosts": only}).hosts
        for name, why in (("fig", "tunnel"), ("node", "circle"), ("far", "circle")):
            self.check(h[name], True, why)

    def test_two_that_run_the_control_app_both_keep_it(self):
        h = self.fleet({"hosts": {n: {"role": "node", "node": {"modules": ["control"]}, "unlock": {"rings": ["infra"]}} for n in ("a", "b")}}).hosts
        for m in h.values():
            self.check(m, True, "control-node")

    def test_two_or_three_in_a_circle_need_two_answers(self):
        for names in (["one", "two"], ["one", "two", "three"]):
            hosts = {name: server(name, other, "outside", threshold=2)
                     for name, other in zip(names, names[1:] + names[:1])}
            for h in self.fleet({"hosts": hosts}).hosts.values():
                self.check(h, True, "circle")
            hosts[names[-1]]["unlock"]["threshold"] = 1
            for h in self.fleet({"hosts": hosts}).hosts.values():
                self.check(h, False, "")

    def test_an_emergency_reply_cannot_count_as_two_regular_replies(self):
        f = self.fleet({"hosts": {"server": server("infra"), "second": server("two"),
                                  "client": {"unlock": {"rings": ["infra", "two"], "threshold": 2}}}})
        servers = {"infra": (f.hosts["server"], 7500)}
        box = test_tang_keys.Sandbox(self)
        box.t("keys", "client", "client.now", "2.now")
        box.t("open", "15", "2.now")

        def ask(server, ring, cmd, names, *minutes):
            return box.t(cmd, *map(str, minutes), *names).stdout

        with mock.patch.object(tangkeys, "ask", ask):
            self.assertFalse(tangkeys.lend(f, servers, ["client"], 2))
            box.t("open", "15", "client.now")
            for failed in (tangkeys.unlend(f, servers, ["client"]), tangkeys.lend(f, servers, ["client"], 2)):
                self.assertIn("emergency", failed["infra", "server"])
            self.assertTrue(box.answers("client.now"))

    def test_a_persons_switch_wins(self):
        for on in (True, False):
            defaults = self.base_defaults(unlock={"ssh": on})
            hosts = {"one": server("one", "two"), "two": server("two", "one", ssh=not on),
                     "three": server("three", "one"), "alone": {"unlock": {"ssh": False}}}
            f = self.fleet({"defaults": defaults, "hosts": hosts})
            for name, value in (("one", on), ("two", not on), ("three", on), ("alone", False)):
                self.check(f.hosts[name], value, "set")
            self.assertEqual(f.raw["hosts"], hosts)


class TestSafeApply(t.Base):
    def setUp(self):
        super().setUp()
        self.tree = {"t": 2, "pins": {"tang": [{"url": "http://one"}, {"url": "http://two"}]}}
        self.listing = "device /dev/vda3\n1: sss '%s'\n" % json.dumps(self.tree)
        self.enterContext(mock.patch.object(unlock, "tree", return_value=self.tree))
        self.enterContext(mock.patch.object(unlock.luks, "current_key", return_value="password"))
        self.enterContext(mock.patch.object(unlock, "_coreos_key"))
        self.enterContext(mock.patch.object(unlock, "_listing", return_value=self.listing))
        self.enterContext(mock.patch.object(unlock, "data_disks", return_value={}))
        self.enterContext(mock.patch.object(tangkeys, "lend", return_value={}))
        self.enterContext(mock.patch.object(tangkeys, "unlend", return_value={}))
        self.enterContext(mock.patch.object(unlock.bootrelay, "no_boot_ssh"))
        self.remove = self.enterContext(mock.patch.object(targets.get("ucore").boot, "remove", return_value=(b"", [])))
        self.install = self.enterContext(mock.patch.object(unlock, "_initramfs_ssh", return_value=[]))
        self.said = self.enterContext(mock.patch.object(util, "say"))
        self.enterContext(mock.patch.object(unlock.remote, "run", self.run_remote))
        self.passes, self.proofs = True, []

    def run_remote(self, tgt, script, data=None, **kw):
        if script in (unlock.BIND_SCRIPT, unlock.VERIFY_SCRIPT):
            got, log = test_tang_keys.TestTheNewBindingFirst.run_bind(self, self.passes, data=data, script=script)
            self.proofs.append(log)
            if got.returncode:
                raise util.KiwiError(got.stderr.decode())
            return got.stdout
        return b""

    def host(self, **kw):
        h = self.fleet({"hosts": {"client": {"unlock": dict(rings=["one", "two"], threshold=2, **kw)}}}).hosts["client"]
        util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), '{"client": []}')     # (an earlier apply put Boot SSH in)
        return h

    def test_an_existing_binding_must_open_here(self):
        h = self.host()
        self.passes = False
        self.assertFalse(unlock.bind(h, "t", {}))
        self.remove.assert_not_called()
        self.assertIn("Boot SSH stays", str(self.said.call_args_list))
        self.passes, self.proofs = True, []
        self.assertFalse(unlock.bind(h, "t", {}))
        self.remove.assert_called_once()
        self.assertIn("clevis luks pass -d /dev/vda3 -s 1", self.proofs[0])
        self.assertIn("cryptsetup open --test-passphrase --key-slot 1", self.proofs[0])
        self.assertNotIn("luks bind", self.proofs[0])

    def test_a_silent_server_then_an_answer(self):
        h = self.host()
        self.passes = None
        unlock.bind(h, "t", {})
        self.assertIn("clevis luks pass", self.proofs[0])
        self.assertNotIn("cryptsetup open", self.proofs[0])
        self.remove.assert_not_called()
        self.install.assert_called_once()       # (with the keys of now: a controller that is gone does not log in there)
        self.assertIn("Boot SSH stays", str(self.said.call_args_list))
        self.passes = True
        unlock.bind(h, "t", {})
        self.remove.assert_called_once()

    def test_the_first_binding_and_a_replacement_use_the_new_slot_once(self):
        for old in ("", "1: sss '{\"t\":1,\"pins\":{\"tang\":[{\"url\":\"http://old\"}]}}'\n"):
            self.remove.reset_mock()
            with mock.patch.object(unlock, "_listing", side_effect=["device /dev/vda3\n" + old, self.listing.replace("1:", "2:")]):
                self.assertTrue(unlock.bind(self.host(), "t", {}))
            self.remove.assert_called_once()
            self.assertEqual(self.proofs[-1].count("clevis luks pass"), 1)
            self.assertIn("cryptsetup open --test-passphrase --key-slot 2", self.proofs[-1])

    def test_a_failed_replacement_preserves_both_ways_in(self):
        h = self.host()
        self.passes = False
        with mock.patch.object(unlock, "_listing", return_value=self.listing.replace("http://one", "http://old")), \
                self.assertRaisesRegex(util.KiwiError, "old binding stays") as failure:
            unlock.bind(h, "t", {})
        with mock.patch.object(util, "warn"):
            cli.tang_away(h, "t", {}, failure.exception)
        self.assertIn("Boot SSH stays", str(self.said.call_args_list))
        self.assertIn("unbind -f -d /dev/vda3 -s 2", self.proofs[0])
        self.assertNotIn("unbind -f -d /dev/vda3 -s 1", self.proofs[0])
        self.remove.assert_not_called()
        self.install.assert_called_once()

    def test_failed_bind_leaves_boot_ssh_alone_unless_switched_off(self):
        for settings in ({}, {"ssh": False}):
            h = self.host(**settings)
            with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
                cli.tang_away(h, "t", {}, util.KiwiError("silent"))
            if settings:
                self.remove.assert_called_once()
                self.install.assert_not_called()
            else:
                self.remove.assert_not_called()
                self.install.assert_called_once()
                self.install.reset_mock()
                self.assertIn("Boot SSH stays", str(self.said.call_args_list))

    def test_nothing_is_said_or_put_back_once_it_is_gone(self):
        """Tang opened the disk with an earlier apply and Boot SSH went. A Tang server that is silent in a later one changes nothing."""
        h = self.host()
        util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), "{}")
        self.passes = None
        unlock.bind(h, "t", {})
        with mock.patch.object(util, "warn"), mock.patch.object(cli, "data_disk_keys"):
            cli.tang_away(h, "t", {}, util.KiwiError("silent"))
        self.remove.assert_not_called()
        self.install.assert_not_called()
        self.assertNotIn("Boot SSH", str(self.said.call_args_list))
        self.assertFalse(h.boot_ssh_pending)

    def test_switch_off_does_not_need_proof(self):
        h = self.host(ssh=False)
        unlock.bind(h, "t", {})
        self.remove.assert_called_once()
        self.assertEqual(self.proofs, [])
        self.assertEqual(h.boot_ssh_reason, "set")

    def test_last_server_stays_until_boot_ssh_is_in(self):
        h = self.fleet({"hosts": {"client": {"target": "debian", "debian": {"encrypt": True}}}}).hosts["client"]
        calls = []
        with mock.patch.object(unlock, "unbind_rings", side_effect=lambda *a: calls.append("unbind")), \
                mock.patch.object(util, "warn") as warn:
            self.install.side_effect = util.KiwiError("full")
            cli.without_tang(h, "t")
            self.assertEqual(calls, [])
            self.assertIn("Tang binding stays", str(warn.call_args))
            with mock.patch.object(unlock, "data_rows", return_value=[("/data", "file")]):
                cli.data_disk_keys(h, "t")
                unlock.data_disks.assert_called_once_with(h, "t", password_only=True)
            self.install.side_effect = lambda *a: unlock.images_said(h, b"image kernel failed 0 - full")
            cli.without_tang(h, "t", control=True)
            unlock.forget_images(h)
            self.assertEqual(calls, [])
            self.install.side_effect = lambda *a: calls.append("installed") or []
            cli.without_tang(h, "t", control=True)
            self.assertEqual(calls, ["installed", "unbind"])

    def test_a_new_control_node_gets_ssh_before_replacing_a_binding(self):
        h = self.fleet({"hosts": {"client": {"role": "node", "node": {"modules": ["control"]},
                                             "unlock": {"rings": ["one", "two"], "threshold": 2}}}}).hosts["client"]
        self.install.side_effect = util.KiwiError("full")
        with mock.patch.object(unlock, "_rebind") as rebind, self.assertRaises(unlock.BootSSHFailed):
            unlock.bind(h, "t", {})
        rebind.assert_not_called()
        self.assertTrue(h.boot_ssh_pending)

    def test_first_boot_on_install_media(self):
        for settings in ({}, {"ssh": False}):
            h = self.fleet({"hosts": {"client": {"target": "debian", "debian": {"encrypt": True},
                                                 "unlock": dict(rings=["one"], **settings)}}}).hosts["client"]
            self.assertFalse(h.cfg["unlock"]["ssh"])
            self.assertEqual(debian._ssh_at_boot(h), not settings)
            with mock.patch.object(unlock.luks, "at_first_boot", return_value=True):
                self.assertEqual(unlock.takes_password(h), not settings)

    def test_a_reinstall_with_an_older_key_on_record_can_still_use_its_media(self):
        h = test_unlock_set.network(self).hosts["lychee"]
        with mock.patch.object(unlock.luks, "on_media", return_value=("new once", "")), \
                mock.patch.object(unlock.remote, "_answers", return_value=True), \
                mock.patch.object(unlock, "_initramfs_ssh_argv", return_value=["StrictHostKeyChecking=yes"]), \
                mock.patch.object(unlock, "_send_password", return_value=mock.Mock(returncode=0)) as sent:
            self.assertFalse(unlock.luks.at_first_boot(h))
            unlock.type_key(h, ways=[("192.0.2.1", 2222, None)])
            sent.assert_called_once()

    def test_removal_cannot_bypass_proof_or_forget_a_failed_removal(self):
        h = self.host()
        unlock.boot_ssh_off(h, "t")
        self.remove.assert_not_called()
        self.assertTrue(h.boot_ssh_pending)
        unlock.forget_images(h)
        self.remove.side_effect = util.KiwiError("cannot rebuild")
        with mock.patch.object(util, "warn"):
            unlock.bind(h, "t", {})
        self.remove.assert_called_once()
        self.assertTrue(h.boot_ssh_pending)

    def test_silent_first_apply_records_boot_ssh_for_an_adopted_machine(self):
        h = self.host()
        self.passes = False
        state = {"applied": {"client": 10}}
        h.boot_ssh_first = cli.first_boot_ssh(h, SimpleNamespace(**{"as": "root@client"}), state)

        def installing(host, tgt, servers):
            self.assertTrue(unlock.bootrelay._basic(host))  # Keep the way in through its master on this first boot too.
            return []

        self.install.side_effect = installing
        unlock.bind(h, "t", {})
        self.install.assert_called_once_with(h, "t", {})
        self.remove.assert_not_called()
        self.assertTrue(h.boot_ssh_pending)

    def test_kept_ssh_remains_usable_until_proof(self):
        h = self.host()
        util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), '{"client": []}')
        self.assertTrue(unlock.takes_password(h))
        self.assertFalse(cli.first_boot_ssh(h, SimpleNamespace(), {}))
        unlock.bind(h, "t", {})
        self.assertFalse(unlock.takes_password(h))

    def test_the_disk_must_have_the_slot_that_passed(self):
        with mock.patch.object(unlock, "_listing", side_effect=["device /dev/vda3\n", self.listing]):
            unlock.bind(self.host(), "t", {})
        self.remove.assert_not_called()
        self.assertIn("Boot SSH stays", str(self.said.call_args_list))

    def test_a_failed_first_removal_stays_on_record(self):
        for left in (False, True):
            h = self.host()
            util.write_text(h.fleet.resolve_path(unlock.CONTROLLER_KEYS_IN), "{}")
            h.boot_ssh_first = True
            self.remove.side_effect = None if left else util.KiwiError("cannot rebuild")
            self.remove.return_value = (b"", ["6.1"] if left else [])
            with mock.patch.object(util, "warn"):
                unlock.bind(h, "t", {})
            self.assertTrue(h.boot_ssh_pending)
            self.assertTrue(unlock.takes_password(h))       # Unlock disk goes on using it, and the next apply asks Tang again

    def test_one_silent_server_of_several_does_not_hold_it_up(self):
        away = {("two", "plum"): "away", ("old", "fig"): "away"}
        for need, failed, gone in ((1, away, True), (1, {("one", "fig"): tangkeys.EMERGENCY_OPEN}, True), (2, away, False),
                                   (2, {("old", "fig"): "away"}, True), (2, {("one", "fig"): tangkeys.EMERGENCY_OPEN}, False)):
            h = self.host()
            h.cfg["unlock"]["threshold"] = need
            self.remove.reset_mock()
            with mock.patch.object(tangkeys, "lend", return_value=dict(failed)):
                unlock.bind(h, "t", {})
            self.assertEqual((self.remove.called, h.boot_ssh_pending), (gone, not gone), (need, failed))

    def test_a_silent_server_cannot_be_hidden_by_an_emergency_key(self):
        with mock.patch.object(tangkeys, "lend", return_value={("two", "plum"): "away"}):
            unlock.bind(self.host(), "t", {})
        self.remove.assert_not_called()
        self.assertIn("Boot SSH stays", str(self.said.call_args_list))


class TestSwitch(test_unlock_set.Controls):
    def test_row_settings_and_command_agree(self):
        f = test_unlock_set.network(self)
        self.assertIs(self.shown(f, "lychee", "ssh"), False)
        # Its current boot image can still take the password until Apply has proved Tang.
        util.write_text(f.resolve_path(unlock.CONTROLLER_KEYS_IN), '{"lychee": []}')
        rows = unlock.picture(f, self.roles, self.ms)
        m = next(r for r in rows if r["name"] == "lychee")
        self.assertFalse(m["ssh"])
        self.assertTrue(m["over_ssh"])
        self.assertEqual(m["ssh_reason"], "")
        ssh = next(r for r in ui.ways_to_unlock(rows, m) if r["title"] == "Boot SSH")
        self.assertEqual(ssh["sub"], "Off: Tang unlocks it")
        self.assertEqual(ssh["switch"]["do"], "unlock-set:ssh:on:lychee")
        lines = []
        unlock.say_picture(rows, out=lines.append)
        self.assertIn("Boot SSH off", next(s for s in lines if s.startswith("lychee")))
        f = self.set_from_row(f, "lychee", "ssh", "on")
        self.assertTrue(f.raw["hosts"]["lychee"]["unlock"]["ssh"])
        self.assertTrue(self.shown(f, "lychee", "ssh"))
        lines = []
        unlock.say_picture(unlock.picture(f, self.roles, self.ms), out=lines.append)
        self.assertIn("Boot SSH on", next(s for s in lines if s.startswith("lychee")))
        f = self.set_from_row(f, "lychee", "ssh", "off")
        self.assertIs(f.raw["hosts"]["lychee"]["unlock"]["ssh"], False)
        # The same choice as under defaults still belongs to this machine if that network setting changes later.
        f.raw["defaults"]["unlock"] = {"ssh": True}
        f = self.set_from_row(self.fleet(f.raw), "lychee", "ssh", "on")
        self.assertIs(f.raw["hosts"]["lychee"]["unlock"]["ssh"], True)

    def test_last_server_question_predicts_the_setting_after_apply(self):
        for settings in ({}, {"ssh": False}, {"ssh": True}):
            f = test_unlock_set.network(self, lychee=settings)
            rows = unlock.picture(f, self.roles, self.ms)
            m = next(r for r in rows if r["name"] == "lychee")
            question = next(r for r in ui.tang_controls(rows, m) if r["title"] == "papaya")["switch"]["ask"][1]
            f = self.set_from_row(f, "lychee", "tang-off", "infra")
            self.assertEqual("Unlock disk" in question, settings.get("ssh", True))
            self.assertEqual(f.hosts["lychee"].cfg["unlock"]["ssh"], "Unlock disk" in question)

    def test_a_pc_has_no_boot_ssh_even_with_an_inherited_choice(self):
        f = self.fleet({"defaults": self.base_defaults(unlock={"ssh": True}),
                        "hosts": {"pc": {"target": "pc", "unlock": {"rings": ["infra"]}}}})
        rows = unlock.picture(f, self.roles, self.ms)
        self.assertTrue(f.hosts["pc"].cfg["unlock"]["ssh"])
        self.assertFalse(rows[0]["ssh"])
        self.assertNotIn("Boot SSH", [r["title"] for r in ui.ways_to_unlock(rows, rows[0])])
        self.assertNotIn("unlock.ssh", [x["name"] for g in self.groups(f, "pc") for x in g["fields"]])

    def test_new_encrypted_machines_with_tang_do_not_pin_the_switch(self):
        h = {"unlock": {"rings": ["home"]}}
        targets.get("debian").new_install(h)
        self.assertEqual(h["unlock"], {"rings": ["home"]})
        for name in ("debian", "armbian"):
            lines, _ = targets.get(name).setup_fields([], "home", board="odroidm1", builder="builder", accept_plain=False,
                                                      as_is=False, inherited_disk=False, arch="amd64")
            self.assertIn("    unlock: { rings: [home] }", lines)

    def test_settings_in_the_app_and_on_the_page_show_the_same_choice(self):
        # Exercise the app's Settings rows without a display, as in TestForm.
        import ast
        from pathlib import Path
        tree = ast.parse((Path(test_unlock_set.ROOT) / "gui" / "kiwi-server-gui").read_text())
        editor = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Form")
        editor.body = [n for n in editor.body if isinstance(n, ast.FunctionDef) and n.name in ("bool_row", "model_row")]
        ns = {"Gtk": mock.Mock(), "Adw": mock.Mock()}
        exec(compile(ast.Module([editor], []), "kiwi-server-gui", "exec"), ns)
        app = ns["Form"]()
        app.inherited = app.current = lambda field: None
        app.role_name = lambda: "node"
        app.row_for = app.bool_row
        f = test_unlock_set.network(self)
        for host, label in ((None, "Automatic"), ("lychee", "Automatic (off)"), ("papaya", "Automatic (on)")):
            field = next(x for g in self.groups(f, host) for x in g["fields"] if x["name"] == "unlock.ssh")
            r = ui.setting(field, host)
            self.assertEqual(r["field"]["value"], "")
            self.assertEqual([o["label"] for o in r["field"]["options"]], [label, "On", "Off"])
            app.scope = host or "defaults"
            app.model_row(r)
            ns["Gtk"].StringList.new.assert_called_with([label, "On", "Off"])

    def test_a_spare_tunnel_keeps_working(self):
        """The control node's own Tang server as the spare way beside one that answers directly: written down by a person, it comes in
        through Boot SSH as before."""
        for need in (1, 2):
            f = test_unlock_set.network(self, lychee={"rings": ["infra", "home"], "threshold": need, "via": {"home": "http://127.0.0.1:7500"}})
            self.assertIs(f.hosts["lychee"].cfg["unlock"]["ssh"], True)
            with mock.patch.object(unlock, "open_disk") as forward, mock.patch.object(unlock, "waiting_place", return_value=None), \
                    mock.patch.object(tangkeys, "let", return_value={"lychee": ["papaya", "lime"]}), mock.patch.object(util, "say"):
                cli.unlock_disks(f, {}, ["lychee"])
            forward.assert_called_once()
