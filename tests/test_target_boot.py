"""The boot system and the system disk, including where install settings and the running disk differ."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import atrest, cli, config, luks, setup, targets, unlock, util, windows  # noqa: E402

KEY = "ssh-ed25519 AAAAtest"
DROPBEAR = ("debian", "armbian")
OPENSSH = ("coreos", "ucore")


class TargetBoot(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())
        self.path = os.path.join(self.dir, "fleet.yaml")
        key = os.path.join(self.dir, "test")
        util.write_text(key + ".pub", KEY + " test comment\n")
        self.enterContext(mock.patch.object(unlock, "_unlock_key", return_value=key))
        self.enterContext(mock.patch.object(unlock, "opener_key", return_value=key))

    def host(self, target, **settings):
        return config.Fleet(self.path, {"defaults": {"role": "bare", "disk": "auto"},
                                        "hosts": {"fig": dict(settings, target=target)}}).hosts["fig"]

    def forwarded(self, name):
        return self.host(name, unlock={"ssh": True, "rings": ["home", "house"], "ssh_from": ["192.0.2.0/24", "10.0.0.0/8"],
                                       "via": {"home": "http://127.0.0.1:7555", "house": "http://127.0.0.1:7556"}})

    def test_rendered_boot_files(self):
        # SHA-256 of the rendered files from c5e1f7369c6f8c7c9c29a3058cfcd7125f3981e8.
        from kiwiserver.targets.debian import initramfs

        before = {
            "dropbear": {
                "direct": "d5bd58df740b66f34c0c11a13a2f7f3f94043ab6f04f742ccda9647e099818ce",
                "direct-keys": "cfd0820a808f223b492fb4f5f1e820cd7a4ed8f09287cbcf0e48bd6ce526037a",
                "forwarded": "f6e58e1d62bbd836df299fba62fe4759d0ee3841d6a53fecffa6b6194886a2ce",
                "forwarded-keys": "3591de091d3e24e6e72329e7cd2c971227a5f976b6b0fe2a9676ec62b5c240a1",
                "remove": "c9b1168514d12bdaecfd8756b76cac6ff07a7f33e0da0917f4c17c3065c5f720",
                "network": "cbcfe1594e3fa38bd61e5c164051b3a0e9d023fc736babcc44a54740529b681c",
                "tpm": "73cedba2acdbede83a0c54678bb28664bb8262325c5507d1cf6b6fa7a6834153",
            },
            "sshd": {
                "direct": "da7ba882161f6c904cae30c80fa0f66db8fef9b3f8ec2e37923999920bfc066f",
                "direct-keys": "94c95bfdedd40d8ae92cf80076c327857a3b569df8a40477969ccefa8e146a01",
                "forwarded": "15267897669cb44181544bd20fe84c1b81dcd1242c7dc48a22768ed17554e94b",
                "forwarded-keys": "803b5405bf4d1214e262b8c17bbdcc4bef0ce754a72ce5cbb955c348b14ea77f",
                "remove": "6cdb6e737224aa3ec8e6f00bc8424cf8f6797331bde50aef081988c2829b9d07",
            },
        }
        for name in DROPBEAR + OPENSSH:
            boot = targets.get(name).boot
            files = {}
            for mode, host in (("direct", self.host(name)), ("forwarded", self.forwarded(name))):
                relay = [] if mode == "direct" else [("pear", "192.0.2.1", 22, "10.0.0.1", 60001, boot.SSH_PORT)]
                with mock.patch.object(unlock.bootrelay, "participants", return_value={"fig": 60001} if relay else {}), \
                        mock.patch.object(unlock.bootrelay, "known_hosts", return_value="pear " + KEY + "\n"):
                    files[mode] = boot.prepare(host, relay)
                files[mode + "-keys"] = "\n".join(unlock.authorized_lines(host, controllers={"pixel": KEY + " phone"})) + "\n"
            with mock.patch.object(unlock.remote, "run", return_value=b"") as run:
                boot.remove(host, "t", None)
                files["remove"] = run.call_args.args[1]
            if name in DROPBEAR:
                files.update(network=initramfs.PREPARE_DEBIAN, tpm=boot.self_unlock())
            self.assertEqual({k: hashlib.sha256(v.encode()).hexdigest() for k, v in files.items()}, before[boot.SERVER], name)

    def test_away_boot_files(self):
        from kiwiserver import awayboot
        self.assertEqual(hashlib.sha256(awayboot.PLAIN_LOOP.encode()).hexdigest(),
                         "0c88ce64d5886cc7c97c36757af67d8273f2382c4877bff4fcb718ab90bb17c9")
        self.assertEqual(awayboot.SUM, "76b9ed0353c5d558")

    def test_private_host_key_and_port_without_forwarding(self):
        from kiwiserver.targets import _bootssh
        self.assertEqual(_bootssh.dropbear_options(2222, "/keys/host"), "-p 2222 -s -j -k -T 3 -I 600 -r /keys/host")
        lines = _bootssh.sshd_config("/keys/public", port=2222, host_key="/keys/host").splitlines()
        for option in ("Port 2222", "HostKey /keys/host", "AuthorizedKeysFile /keys/public", "AllowTcpForwarding no",
                       "DisableForwarding yes", "PermitTTY no", "AllowUsers root"):
            self.assertIn(option, lines)
        with self.assertRaises(ValueError):
            _bootssh.boot_unlock("/dev/disk;exit")

    def test_ssh_paths_stay_in_one_setting(self):
        from kiwiserver.targets import _bootssh
        for path in ("/keys/a b", "/keys/a\nPort 22", "/keys/../file"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                _bootssh.sshd_config(path)
            with self.subTest(host=path), self.assertRaises(ValueError):
                _bootssh.sshd_config("/keys/public", host_key=path)
        with self.assertRaises(ValueError):
            _bootssh.boot_unlock("/dev/../etc/shadow")

    def test_command_paths_are_part_of_the_image(self):
        from kiwiserver.targets import _bootssh
        line = _bootssh.dropbear_controller(KEY, crypttab="/test/crypttab")
        self.assertEqual(line.count("/test/crypttab"), 2)
        self.assertNotIn("/cryptroot/crypttab", line)
        self.assertIn("exec /test/unlock;;", _bootssh.openssh_controller(KEY, unlock="/test/unlock"))
        with self.assertRaises(ValueError):
            _bootssh.openssh_controller(KEY, unlock="/test/unlock; sh")

    def test_servers_and_ports_come_from_the_folder(self):
        for name in DROPBEAR + OPENSSH:
            s = targets.get(name)
            h = self.forwarded(name)
            self.assertEqual((s.boot.SERVER, unlock.ssh_port(h)), ("dropbear", 2222) if name in DROPBEAR else ("sshd", 22))
            self.assertEqual(s.BOOT_SSH_PORT, unlock.ssh_port(h))
            with mock.patch.object(s.boot, "SSH_PORT", 2223):
                self.assertEqual(unlock.ssh_port(h), 2223)
            with mock.patch.object(s.boot, "authorized_line", return_value="fleet"), \
                    mock.patch.object(s.boot, "controller_line", return_value="phone"), \
                    mock.patch.object(s.boot, "opener_line", return_value="opener"):
                self.assertEqual(unlock.authorized_lines(h, controllers={"pixel": KEY}), ["fleet", "phone"])
                self.assertEqual(unlock.opener_line(h, h, 7555), "opener")

    def test_dropbear_only_accepts_its_own_options(self):
        lock = "no-agent-forwarding,no-X11-forwarding,no-pty,"
        from kiwiserver.targets.debian import boot
        command = 'command="%s" ' % boot.COMMAND
        self.assertTrue(boot.COMMAND.startswith("case $SSH_ORIGINAL_COMMAND in unlock) cryptroot-unlock;; *) echo kiwi-unlock-connected; sleep 900; exit;; esac"))
        self.assertNotIn('"', boot.COMMAND)         # (dropbear's option is one double-quoted string)
        for name in DROPBEAR:
            h = self.forwarded(name)
            self.assertEqual(unlock.authorized_lines(h, controllers={"pixel": KEY}),
                             [lock + command + KEY, lock + "no-port-forwarding," + command + KEY])
            self.assertEqual(unlock.opener_line(h, h, 7555), lock + 'command="echo kiwi-unlock-connected; sleep 900" ' + KEY)
            self.assertEqual(unlock._ssh_nets(h.fleet, h), [])
            self.assertIn("-p 2222 -s -j -T", unlock.dropbear_conf(h))
            h.cfg["unlock"]["via"] = {}
            self.assertIn("-j -k -T", unlock.dropbear_conf(h))
            self.assertEqual(unlock.authorized_line(h), lock + "no-port-forwarding," + command + KEY)

    def test_openssh_limits_the_fleet_and_opener_to_their_ports_and_the_phone_to_unlock(self):
        source = 'from="192.0.2.0/24,10.0.0.0/8"'
        command = 'command="case $SSH_ORIGINAL_COMMAND in unlock) exec /usr/bin/kiwi-boot-unlock;; *) echo kiwi-unlock-connected; sleep 900;; esac"'
        tunnel = 'restrict,port-forwarding,permitlisten="127.0.0.1:7555",'
        for name in OPENSSH:
            h = self.forwarded(name)
            self.assertEqual(unlock.authorized_lines(h, controllers={"pixel": KEY + " phone"}),
                             [tunnel + 'permitlisten="127.0.0.1:7556",' + command + ',' + source + " " + KEY,
                              'restrict,' + source + ',' + command + " " + KEY])
            self.assertEqual(unlock.opener_line(h, h, 7555), tunnel + 'command="echo kiwi-unlock-connected; sleep 900" ' + KEY)
            self.assertEqual(unlock._ssh_nets(h.fleet, h), [[h.fleet.mesh_default(), "VPN"]])

    def test_ram_has_no_unlock_server_even_if_ssh_was_requested(self):
        h = self.host("coreos-ram", unlock={"ssh": True})
        self.assertFalse(targets.get(h.target).boot.SERVER)
        self.assertFalse(unlock.ssh_only(h) or unlock.takes_password(h))
        self.assertEqual(unlock._ssh_nets(h.fleet, h), [])
        self.assertEqual(unlock.ssh_port(h), 22)

    def test_prepare_and_remove_use_the_boot_implementation(self):
        for name in DROPBEAR + OPENSSH:
            h = self.forwarded(name)
            boot = targets.get(name).boot
            with mock.patch.object(boot, "prepare", return_value="script") as prepare, \
                    mock.patch.object(unlock.bootrelay, "boot_targets", return_value=[]), \
                    mock.patch.object(unlock.remote, "run", return_value=b"") as run:
                with self.assertRaisesRegex(util.KiwiError, "no SSH host key"):
                    unlock._initramfs_ssh(h, "target")
                prepare.assert_called_once_with(h, [])
                self.assertTrue(run.call_args.args[1].endswith("script"))
                self.assertEqual(run.call_args.args[2], (unlock.authorized_line(h) + "\n").encode())
                self.assertEqual(run.call_args.args[1].startswith("MARK="), name in OPENSSH)
            h.cfg["unlock"]["ssh"] = False
            with mock.patch.object(boot, "remove", return_value=(b"", [])) as remove, \
                    mock.patch.object(unlock.bootrelay, "no_boot_ssh"):
                self.assertFalse(unlock.boot_ssh_off(h, "target"))
                remove.assert_called_once_with(h, "target", None, "rm -f %s\n" % unlock.BOOT_SSH_OUT)

    def test_clevis_and_network_stay_on_the_right_side_of_binding(self):
        for name in DROPBEAR + OPENSSH:
            h = self.host(name, unlock={"rings": ["home"], "ssh": False}, network={"interface": "eth1"})
            ran = []

            def run(tgt, script, data=None):
                ran.append((script, data))
                return b""

            with mock.patch.object(unlock, "_coreos_key", side_effect=lambda *a: ran.append("console")), \
                    mock.patch.object(unlock.luks, "current_key", return_value="key"), \
                    mock.patch.object(unlock, "_binding_trees", return_value=({}, ())), \
                    mock.patch.object(unlock, "leash_script", return_value=""), \
                    mock.patch.object(unlock, "_rebind", side_effect=lambda *a, **k: ran.append("bind")), \
                    mock.patch.object(unlock, "boot_ssh_off", side_effect=lambda *a: ran.append("off")), \
                    mock.patch.object(unlock.remote, "run", run), \
                    mock.patch.object(unlock, "data_disks", side_effect=util.KiwiError("end")):
                with self.assertRaisesRegex(util.KiwiError, "end"):
                    unlock.bind(h, "target", {}, force=True)
            if name in DROPBEAR:
                self.assertEqual(ran[:2], [(unlock.PREPARE_DEBIAN, b":::::IFACE:dhcp\neth1\n"), "bind"])
                self.assertEqual(ran[-1], "off")
            else:
                self.assertEqual(ran[:3], ["console", "bind", (unlock.BOOT_NETWORK_COREOS, b"rd.neednet=1\n")])
                self.assertEqual(ran[-2:], ["off", (unlock.RING_TIMEOUTS_COREOS, None)])
            self.assertEqual((unlock.GROW_SCRIPT, b"key\n") in ran, name == "armbian")

    def test_only_initramfs_tools_adds_the_tpm_hook_for_self_unlock(self):
        for s in targets.every():
            h = self.host(s.NAME)
            script = unlock.selfunlock.install_text(h)
            self.assertEqual("clevis-tpm2" in script, s.NAME in DROPBEAR)
            self.assertEqual(unlock.BOOT_IMAGES in script, s.NAME in DROPBEAR)
            with mock.patch.object(s.boot, "self_unlock", return_value="hook"):
                self.assertEqual(unlock.selfunlock.install_text(h), unlock.selfunlock.INSTALL.replace("PREPARE_HERE", "hook"))

    def test_tunnel_scripts_include_the_right_client_and_remove_stale_files(self):
        for name in DROPBEAR + OPENSSH:
            h = self.forwarded(name)
            boot = targets.get(name).boot
            master = ("pear", "192.0.2.1", 222, "10.0.0.1", 61001, unlock.ssh_port(h))
            with mock.patch.object(unlock.bootrelay, "participants", return_value={"fig": 61001}), \
                    mock.patch.object(unlock.bootrelay, "known_hosts", return_value="known\n"):
                script = boot.prepare(h, [master])
                off = boot.prepare(h, [])
            self.assertIn("pear 192.0.2.1 222 10.0.0.1 61001 %d\n" % master[-1], script)
            self.assertIn('hosts/pear" 0600', script)
            self.assertIn("known\n", script)
            self.assertNotIn("hosts/pear", off)
            self.assertIn("relay_key='1' relay_on=''", off)
            self.assertIn('rm -f "${r:?}/targets"', off)
            if name in DROPBEAR:
                self.assertIn("copy_exec /usr/bin/dbclient", script)
                self.assertIn("chmod 0600", script)
                self.assertNotIn("kiwi-relay.service", script)
            else:
                self.assertIn("kiwi-relay.service", script)
                self.assertIn("ssh -i $d/key", script)
                self.assertNotIn("dbclient", script)

    def test_only_a_complete_removal_forgets_the_controllers(self):
        for name in DROPBEAR + OPENSSH:
            h = self.host(name, unlock={"ssh": False, "rings": ["home"]})
            unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_IN, {"fig": ["phone"]})
            out = b"purge failed full\n" if name in DROPBEAR else b"removed\nkept for a rollback\n"
            with mock.patch.object(unlock.remote, "run", return_value=out), \
                    mock.patch.object(unlock.bootrelay, "no_boot_ssh") as remove, \
                    mock.patch.object(util, "say") as say, mock.patch.object(util, "warn") as warn:
                self.assertEqual(unlock.boot_ssh_off(h, "t"), name in OPENSSH)
                remove.assert_called_once_with(h)
                self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["fig"] != [], name in DROPBEAR)
                if name in DROPBEAR:
                    self.assertIn("still in its boot systems", warn.call_args.args[0])
                else:
                    self.assertIn("kept for a rollback", say.call_args.args[0])

    def test_setup_and_at_rest_use_the_same_plan_after_merging_defaults(self):
        node = {"role": "node", "network": {"address": "192.0.2.1/24"}, "node": {"tang": {"rings": {"home": "7500"}}}}
        for name, defaults, expected in (("debian", {"debian": {"partitioning": "crypto"}}, True),
                                         ("debian", {"debian": {"encrypt": False}}, False),
                                         ("armbian", {"armbian": {"encrypt": True}}, True),
                                         ("armbian", {"debian": {"encrypt": True}}, False),
                                         ("coreos", {"encryption": False}, False), ("ucore", {}, True)):
            data = {"defaults": dict(defaults, target=name), "hosts": {"fig": node, "pear": {}}}
            h = config.Fleet(self.path, data).hosts["fig"]
            self.assertEqual(atrest.written(h), expected)
            self.assertEqual(bool(setup.second_tang(data, "pear")), expected)
            with mock.patch.object(targets.get(name), "encrypted", return_value=not expected):
                self.assertEqual(atrest.written(h), not expected)
                self.assertEqual(bool(setup.second_tang(data, "pear")), not expected)

    def test_saved_console_key_still_opens_a_disk_after_encryption_is_switched_off(self):
        for name in OPENSSH:
            h = self.host(name, encryption=False)
            self.assertFalse(h.cfg["unlock"]["ssh"])
            util.write_text(luks.key_file(h), "previous", 0o600)
            h = self.host(name, encryption=False)
            self.assertFalse(atrest.written(h))
            self.assertTrue(h.cfg["unlock"]["ssh"])
            self.assertEqual(unlock._way(h), "by a person")
            self.assertFalse(unlock.plain_system(h))
            self.assertEqual(unlock.data_way(h), "")
            os.remove(luks.key_file(h))

    def test_new_disk_has_no_console_key_yet_and_accepting_plain_changes_data_keys_only(self):
        for name in OPENSSH:
            for quiet in ([], [atrest.ACCEPT]):
                h = self.host(name, quiet=quiet)
                self.assertTrue(atrest.written(h))
                self.assertEqual(unlock._way(h), "not encrypted")
                self.assertEqual(cli.disk_opens(h.fleet, h), "not installed yet")
                self.assertEqual(unlock.data_way(h), "" if quiet else "file")
                with mock.patch.object(cli, "fleet_state", return_value={"applied": {"fig": 1}}):
                    self.assertEqual(cli.disk_opens(h.fleet, h), "not encrypted")

    def test_ram_is_safe_even_with_scratch_and_never_asks_for_a_disk_key(self):
        h = self.host("coreos-ram", ram={"scratch_disk": "/dev/sdb"}, unlock={"rings": ["home"]})
        self.assertTrue(atrest.written(h))
        self.assertFalse(luks.uses_one_time_key(h))
        self.assertEqual(unlock._way(h), "in RAM")
        self.assertEqual(windows._facts(h)["rings"], [])
        with self.assertRaisesRegex(util.KiwiError, "It runs in RAM"):
            unlock.selfunlock.turn_on(h, "t")

    def test_root_decisions_are_independent_of_the_install_media_and_boot_program(self):
        h = self.host("ucore")
        s = targets.get(h.target)
        with mock.patch.object(s, "MEDIA", "board"), mock.patch.object(s, "BOOT", "initramfs-tools"):
            self.assertEqual(cli.disk_opens(h.fleet, h), "not installed yet")
            self.assertFalse(unlock.plain_system(h))
            util.write_text(luks.key_file(h), "previous", 0o600)
            self.assertEqual(unlock._way(h), "by a person")
            self.assertTrue(self.host("ucore", encryption=False).cfg["unlock"]["ssh"])

    def test_debian_installer_password_can_differ_from_both_settings_and_running_disk(self):
        h = self.host("debian", debian={"partitioning": "crypto", "passphrase": "installer"})
        self.assertEqual(luks.install_key(h), "installer")
        h.cfg["debian"]["passphrase"] = "later"
        self.assertEqual(luks.on_media(h), ("", "installer"))
        self.assertEqual(luks.shown_key(h), "installer")
        util.write_text(luks.key_file(h), "running", 0o600)
        self.assertEqual(luks.shown_key(h), "running")
        self.assertEqual(luks.on_media(h), ("", "installer"))

    def test_board_builder_uses_once_even_with_a_supplied_key_but_a_handmade_card_does_not(self):
        h = self.host("armbian", armbian={"encrypt": True, "builder": "pear", "passphrase": "later"})
        util.write_text(luks.once_file(h), "once", 0o600)
        self.assertEqual(luks.install_key(h), "once")
        self.assertTrue(luks.unasked(h))
        self.assertEqual(luks.shown_key(h), "once")
        self.assertFalse(luks.at_first_boot(h))  # configured password is present, even while the new image waits
        h.cfg["armbian"]["builder"] = ""
        self.assertFalse(luks.uses_one_time_key(h))
        self.assertEqual(luks.shown_key(h), "later")

    def test_provider_password_excludes_custom_storage_and_an_install_record_wins(self):
        from kiwiserver import providers, reinstall
        with mock.patch.object(providers, "reinstalls", return_value=True):
            for name in OPENSSH:
                h = self.host(name)
                with mock.patch.object(targets.get(name), "MEDIA", "board"):
                    self.assertTrue(luks.opens_itself_once(h))
                for field in ("luks", "boot_device"):
                    h.cfg["coreos"][field] = {"name": "custom"}
                    self.assertFalse(luks.opens_itself_once(h))
                    del h.cfg["coreos"][field]
                h.cfg["encryption"] = False
                self.assertFalse(luks.opens_itself_once(h))
                with mock.patch.object(reinstall, "peek", return_value={"once": True}):
                    self.assertTrue(luks.uses_one_time_key(h))
                    self.assertTrue(luks.wants_reencrypt(h))
            for name in (*DROPBEAR, "coreos-ram"):
                self.assertFalse(luks.opens_itself_once(self.host(name)))

    def test_legacy_reencrypt_default_does_not_supply_another_systems_password(self):
        for name in (*OPENSSH, "coreos-ram", "armbian"):
            h = self.host(name, debian={"passphrase": "debian only", "reencrypt": True})
            self.assertEqual(luks.current_key(h), "")
            self.assertEqual(luks.wants_reencrypt(h), name != "armbian")

    def test_forwarded_ring_waits_for_ucore_to_finish_rebasing(self):
        from kiwiserver.targets.coreos import media
        for name in OPENSSH:
            h = self.forwarded(name)
            with mock.patch.object(unlock, "ring_servers", return_value={}), mock.patch.object(util, "warn"), \
                    mock.patch.object(unlock, "pins", return_value=["pin"]) as pins:
                media.prepare_ignition(mock.Mock(), h)
                self.assertEqual(h.unlock_standin, name == "ucore")
                self.assertEqual(pins.called, name == "coreos")

    def test_console_key_failure_keeps_the_starter_tpm_slot(self):
        h = self.host("coreos")
        with mock.patch.object(unlock.remote, "run", return_value=b"dev /dev/vda4\n1: tpm2 '{}'\n") as run, \
                mock.patch.object(unlock, "_coreos_key", side_effect=util.KiwiError("no key")):
            with self.assertRaisesRegex(util.KiwiError, "no key"):
                targets.get(h.target).disk.without_rings(h, "t")
            run.assert_called_once()
            self.assertIn(atrest.OWN_DISKS, run.call_args.args[1])

    def test_no_ring_and_unavailable_ring_have_different_guards_on_the_control_node(self):
        for name in (*DROPBEAR, *OPENSSH, "coreos-ram"):
            h = self.host(name, debian={"encrypt": True}, armbian={"encrypt": True})
            disk = targets.get(name).disk
            for control in (False, True):
                for failed in (False, True):
                    with mock.patch.object(unlock, "drop_standin") as drop, mock.patch.object(unlock.remote, "run") as run:
                        disk.without_rings(h, "t", control=control, failed=failed)
                        self.assertEqual(drop.called, name in OPENSSH)
                        guard = not control and name not in OPENSSH and (failed or name in DROPBEAR)
                        self.assertEqual(run.called, guard, (name, control, failed))
                        if guard:
                            run.assert_called_once_with("t", unlock.INSTALL_KEY_ONLY)
            self.assertEqual(disk.can_unbind(h), name != "coreos-ram")
            h.cfg["armbian"]["encrypt"] = False
            h.cfg["debian"]["encrypt"] = False
            self.assertEqual(disk.can_unbind(h), name in ("debian", *OPENSSH))

    def test_board_grows_before_the_role_only_when_encrypted(self):
        disk = targets.get("armbian").disk
        with mock.patch.object(unlock, "grow") as grow:
            disk.before_role(self.host("armbian"), "t")
            grow.assert_not_called()
            h = self.host("armbian", armbian={"encrypt": True})
            disk.before_role(h, "t")
            grow.assert_called_once_with(h, "t")

    def test_windows_keep_the_top_level_switch_separate_from_encryption_intent(self):
        for name in DROPBEAR + OPENSSH:
            # Even a plain Debian or board with rings contributes a dependency in the unvalidated plan.
            h = self.host(name, unlock={"rings": ["home"]})
            self.assertEqual(windows._facts(h)["rings"], ["home"])
            with mock.patch.object(targets.get(name).disk, "window_disk", return_value=False):
                self.assertEqual(windows._facts(h)["rings"], [])
            h = self.host(name, encryption=False, unlock={"ssh": True, "rings": ["home"]},
                          debian={"partitioning": "crypto"}, armbian={"encrypt": True})
            self.assertEqual(atrest.written(h), name in DROPBEAR)
            self.assertEqual(unlock._way(h), "by itself")
            self.assertTrue(h.cfg["unlock"]["ssh"])
            self.assertEqual(windows._facts(h)["rings"], [])

    def test_on_demand_has_no_dependency_and_planned_keeps_the_threshold(self):
        h = self.host("debian", debian={"encrypt": True},
                      unlock={"rings": ["home", "house"], "threshold": 2, "at_boot": "planned"})
        self.assertEqual(windows._facts(h)["need"], 2)
        h.cfg["unlock"]["at_boot"] = "on-demand"
        self.assertEqual(windows._facts(h)["need"], 0)

    def test_measured_root_wins_and_accepting_plain_cannot_expose_a_data_key(self):
        h = self.host("ucore", role="node")
        self.assertIsNone(atrest.refusal(h))
        self.assertIn("no secret goes to it", atrest.refusal(h, "none"))
        h.cfg["quiet"] = [atrest.ACCEPT]
        with mock.patch.object(atrest.remote, "run", return_value=b"kiwi-disk none\n"), \
                mock.patch.object(unlock, "data_rows", return_value=[("/srv", "file")]):
            with self.assertRaisesRegex(util.KiwiError, "the key of its data disk at /srv does not go there"):
                atrest.check(h, "t")
        plain = self.host("debian", role="node")
        self.assertIsNone(atrest.refusal(plain, "luks"))
        self.assertIsNone(atrest.refusal(plain, "ram"))
        self.assertIn("no secret goes to it", atrest.refusal(plain))

    def test_board_builder_and_relay_use_the_same_boot_port_as_unlock(self):
        from kiwiserver.targets.armbian import build
        h = self.forwarded("armbian")
        relay = unlock.bootrelay
        with mock.patch.object(targets.get(h.target).boot, "SSH_PORT", 2223), \
                mock.patch.object(relay, "participants", return_value={"fig": 61001}), \
                mock.patch.object(relay, "relay_masters", return_value=[h]), \
                mock.patch.object(relay, "_record", return_value={"masters": {"fig": {"host_key": KEY}}}), \
                mock.patch.object(relay, "_public", return_value="192.0.2.1"), \
                mock.patch.object(relay, "listen_address", return_value="10.0.0.1"):
            self.assertIn("CRYPTROOT_SSH_UNLOCK_PORT=2223 ", build.compile_args({"board": "odroidn2"}))
            self.assertEqual(relay.boot_targets(h)[0][-1], unlock.ssh_port(h))
            self.assertIn("-p 2223 ", unlock.dropbear_conf(h))

    def test_provider_memory_check_still_depends_on_rings_even_for_tpm_installs(self):
        for s in targets.every():
            h = self.host(s.NAME)
            s.disk.check_install_memory(h, 2048)
            h.cfg["unlock"]["rings"] = ["home"]
            s.disk.check_install_memory(h, 0)
            s.disk.check_install_memory(h, 3500)
            if s.NAME == "debian":
                s.disk.check_install_memory(h, 2048)
            else:
                with self.assertRaisesRegex(util.KiwiError, "2048 MiB of memory"):
                    s.disk.check_install_memory(h, 2048)

    def test_only_the_board_builder_already_announced_the_password_in_the_app(self):
        for s in targets.every():
            with mock.patch.object(util, "from_an_app", return_value=True):
                self.assertEqual(s.disk.password_announced(), s.NAME == "armbian")
            with mock.patch.object(util, "from_an_app", return_value=False):
                self.assertFalse(s.disk.password_announced())

    def test_only_ucore_waits_for_the_switch_before_the_first_apply(self):
        from kiwiserver.targets.coreos import install
        with mock.patch.object(install, "wait_for_ucore") as wait:
            for s in targets.every():
                if hasattr(s, "wait_for_install"):
                    s.wait_for_install(s.NAME, "t")
            wait.assert_called_once_with("ucore", "t")

    def test_setup_asks_the_installer_how_a_new_master_will_open(self):
        answers = dict(master_name="fig", master_address="203.0.113.7", domain="papaya.example",
                       timezone="UTC", keyboard="us", admin_key="generate")
        for provider, name in (("", "debian"), ("aws", "coreos")):
            system = targets.get(name)
            with mock.patch.object(system, "new_master", wraps=system.new_master) as install:
                h = setup.make(dict(answers, master_where=provider), self.dir)[0]["hosts"]["fig"]
            install.assert_called_once_with(h)
            self.assertEqual(h["target"], name)
            self.assertNotIn("unlock", h)               # (Boot SSH is on by itself without a Tang server: config.boot_ssh_reasons)
            self.assertEqual(h.get("debian"), {"encrypt": True} if name == "debian" else None)

    def test_adding_a_master_to_existing_text_preserves_the_provider_exception_and_comments(self):
        original = "# own comment\nhosts:\n  pear: {role: node}   # keep this too\n"
        for system in targets.every():
            for provider in ("netcup", "aws"):
                util.write_text(self.path, original)
                setup.add_host(self.path, "fig", "master", target=system.NAME, provider=provider)
                text = util.read_text(self.path)
                self.assertTrue(text.startswith(original))
                self.assertEqual("    debian: { encrypt: true }\n" in text, system.NAME == "debian")
                self.assertNotIn("unlock", text)

    def test_explicit_boot_helpers_keep_their_fallback_without_offering_ram_an_unlock(self):
        # The old low-level helpers also accepted a sketch of a machine with no boot system selected.
        for name in ("coreos-ram", "unknown"):
            h = self.host(name, unlock={"ssh": True})
            self.assertFalse(unlock.takes_password(h))
            self.assertFalse(unlock.ssh_only(h))
            self.assertIn('restrict,command="case ', unlock.authorized_line(h))
            with mock.patch.object(unlock, "_initramfs_ssh") as install, \
                    mock.patch.object(unlock.remote, "run") as send:
                unlock.boot_ssh(h, "t")
                send.assert_called_once_with("t", unlock.BOOT_NETWORK_COREOS, b"rd.neednet=1\n")
                install.assert_called_once_with(h, "t")
            with mock.patch.object(unlock, "_coreos_key", side_effect=util.KiwiError("no key")), \
                    mock.patch.object(unlock.remote, "run") as send:
                with self.assertRaisesRegex(util.KiwiError, "no key"):
                    unlock.bind(h, "t", {})
                send.assert_not_called()

    def test_only_a_distinct_port_identifies_a_boot_server_without_its_host_key(self):
        for name in DROPBEAR + OPENSSH:
            h = self.forwarded(name)
            with mock.patch.object(unlock.remote, "addresses", return_value=["192.0.2.4"]), \
                    mock.patch.object(unlock.remote, "_answers", return_value=True), \
                    mock.patch.object(unlock.remote, "speaks_ssh", return_value=True), \
                    mock.patch.object(unlock, "_known_boot_key", return_value=False), \
                    mock.patch.object(unlock.remote, "shows_key_from", return_value=False):
                self.assertEqual(unlock.boot_key_unknown(h), "192.0.2.4" if name in DROPBEAR else None)
                where = (h, "192.0.2.4", unlock.ssh_port(h))
                self.assertFalse(unlock._waits_at(*where, None))
                self.assertEqual(unlock._waits_at(*where, None, used=True), name in DROPBEAR)
                self.assertTrue(unlock._waits_at(*where, "gate"))

    def test_only_debian_retries_older_installer_passwords_on_a_known_boot_key(self):
        for name in DROPBEAR + OPENSSH:
            h = self.forwarded(name)
            runner = mock.Mock(return_value=mock.Mock(returncode=1, stderr=b"denied"))
            with mock.patch.object(unlock.remote, "_answers", return_value=True), \
                    mock.patch.object(unlock, "_initramfs_ssh_argv", return_value=["StrictHostKeyChecking=yes"]), \
                    mock.patch.object(luks, "shown_key", return_value="shown"), \
                    mock.patch.object(luks, "pending_key", return_value="pending"), \
                    mock.patch.object(luks, "current_key", return_value="current"), \
                    mock.patch.object(luks, "supplied_key", return_value="supplied"), \
                    mock.patch.object(luks, "one_time_key", return_value="once"), \
                    mock.patch.object(luks, "earlier_keys", return_value=["old", "newer", "current"]), \
                    self.assertRaisesRegex(util.KiwiError, "it counts tries"):
                unlock.type_key(h, runner=runner, ways=[("192.0.2.4", unlock.ssh_port(h), None)])
            expected = [b"shown", b"pending"]
            if name == "debian":
                expected += [b"current", b"supplied", b"once", b"newer", b"old"]
            self.assertEqual([call.kwargs["input"] for call in runner.call_args_list], expected)

    def test_the_phone_kit_uses_the_boot_servers_version_rules(self):
        from kiwiserver import bootallow
        for name in DROPBEAR + OPENSSH:
            h = self.forwarded(name)
            for version, supported in (("", None), ("2022.82", False), ("2022.83", True)):
                unlock._keep_json(h.fleet, unlock.BOOT_DROPBEAR, {h.name: version})
                with mock.patch.object(luks, "current_key", return_value="test"), \
                        mock.patch.object(unlock.bootrelay, "boot", return_value=None), \
                        mock.patch.object(bootallow, "kit", return_value=None):
                    machine, = unlock.kit(h.fleet, "phone")["machines"]
                self.assertEqual(machine["dropbear"], version)
                self.assertIs(machine["pq"], supported if name in DROPBEAR else True)

    def test_purge_diagnostic_is_reported_for_any_reply_but_only_dropbear_defers_removal(self):
        for name in OPENSSH + DROPBEAR:
            h = self.host(name, unlock={"ssh": False, "rings": ["home"]})
            unlock._keep_json(h.fleet, unlock.CONTROLLER_KEYS_IN, {"fig": ["phone"]})
            with mock.patch.object(unlock.remote, "run", return_value=b"purge failed full\n"), \
                    mock.patch.object(unlock.bootrelay, "no_boot_ssh"), mock.patch.object(util, "warn") as warn:
                self.assertFalse(unlock.boot_ssh_off(h, "t"))
            warn.assert_called_once_with("fig: its Boot SSH is off, but dropbear-initramfs was not purged (full): "
                                         "it is still in its boot systems. The next apply tries again")
            self.assertEqual(unlock._json_at(h.fleet, unlock.CONTROLLER_KEYS_IN)["fig"] != [], name in DROPBEAR)

    def test_existing_boot_script_imports_still_reach_the_same_helpers(self):
        from kiwiserver import bootopen, bootrelay, selfunlock
        from kiwiserver.targets.armbian import grow
        from kiwiserver.targets.coreos import relay as dracut, slots
        from kiwiserver.targets.debian import initramfs, relay as dropbear

        self.assertIs(unlock.bootopen, bootopen)
        self.assertIs(selfunlock.bootopen, bootopen)
        self.assertIs(unlock.grow, grow.grow)
        self.assertIs(unlock.drop_standin, slots.drop_standin)
        self.assertIs(unlock.images_said, initramfs.images_said)
        self.assertIs(bootrelay.debian_part, dropbear.debian_part)
        self.assertIs(bootrelay.coreos_part, dracut.coreos_part)
        self.assertEqual(selfunlock.PREPARE_DEBIAN, initramfs.PREPARE_TPM)
        self.assertEqual(unlock.BOOT_NETWORK_COREOS, targets.get("ucore").boot.BOOT_NETWORK_COREOS)
