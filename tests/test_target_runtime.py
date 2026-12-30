"""What the running system needs from its target folder."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from kiwi_test import checkout as setUpModule  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

from kiwiserver import baseline, cli, config, control, firmware, partstandby, recovery, renew, roles, runbook, targets, turns, unlock, updateskip, util  # noqa: E402


class Runtime(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())
        self.path = os.path.join(self.dir, "fleet.yaml")

    def host(self, target, **settings):
        return config.Fleet(self.path, {"defaults": {"role": "bare", "disk": "auto"},
                                        "hosts": {"fig": dict(settings, target=target)}}).hosts["fig"]

    def test_role_uses_the_folders_settings_and_step(self):
        role = roles.discover()["bare"]
        for s in targets.every():
            h = self.host(s.NAME)
            with mock.patch.object(s, "baseline_settings", return_value=["settings here"]), \
                    mock.patch.object(s, "baseline_lines", return_value=["step here"]):
                script = roles.render_script(h, role, "V")
                self.assertIn("\nsettings here\nKS_BASELINE_SYSCTL=", script)
                self.assertIn("\nstep here\n", script)

    def test_unknown_system_gets_no_baseline(self):
        h = self.host("unknown")
        self.assertFalse(baseline.applies(h))
        self.assertEqual(roles.baseline_setting_lines(h, None), [])

    def test_baseline_uses_the_current_folder_even_for_a_new_name(self):
        h = self.host("other")
        for system in targets.every():
            with mock.patch.object(targets, "get", return_value=system):
                self.assertEqual(baseline.sysctl_text(h), baseline.SYSCTL)
                self.assertEqual(baseline.applies(h), system.FIREWALL == "nftables")

    def test_firewalld_gets_personal_ports_and_the_tang_list_port_once(self):
        h = self.host("ucore", firewall=False, open_ports=["8123/tcp", "8123/tcp"], network={"dhcp": False, "address": "192.0.2.1/24"})
        bundle = SimpleNamespace(modules=["vip", "tang"], ports=["80/tcp"])
        port = baseline.PEER_PORT
        lines = roles.baseline_setting_lines(h, bundle)
        self.assertEqual(lines[:2], ["KS_BASELINE_PORTS='8123/tcp %s/tcp'" % port, "KS_BASELINE_OPEN='tcp:80 tcp:%s'" % port])
        self.assertTrue(lines[2].startswith("KS_BASELINE_SYSCTL="))
        self.assertEqual(len(lines), 3)

    def test_disabled_nftables_still_has_the_ssh_port_and_rules_to_apply(self):
        for name in ("debian", "armbian", "coreos", "coreos-ram"):
            h = self.host(name, firewall=False, admin={"ssh_port": 222}, open_ports=["8123/tcp"])
            lines = roles.baseline_setting_lines(h, None)
            self.assertEqual(lines[:3], ["KS_BASELINE_FIREWALL=0", "KS_BASELINE_SSH='222'", "KS_BASELINE_OPEN='tcp:8123'"])
            self.assertIn("ssh_new4", lines[3])
            self.assertTrue(lines[4].startswith("KS_BASELINE_SYSCTL="))

    def test_skip_follows_the_folders_services_even_when_updates_are_off(self):
        for s in targets.every():
            h = self.host(s.NAME, updates={"enabled": False})
            expected = {"debian": ["apt-daily-upgrade"], "armbian": ["apt-daily-upgrade"], "coreos-ram": []}
            services = expected.get(s.NAME, ["rpm-ostreed-automatic", "zincati"])
            self.assertEqual([os.path.basename(f[4]) for f in updateskip.services(h)],
                             [u + ".service" for u in ["kiwi-stack-update"] + services])
            with mock.patch.object(s, "UPDATE_SERVICES", ("test-updater",)):
                self.assertIn("/usr/lib/systemd/system/test-updater.service", "\n".join(roles.window_file_lines(h)))

    def test_apt_never_reboots_and_the_script_precedes_the_old_inline_reboot_unit(self):
        for target in ("debian", "armbian"):
            h = self.host(target)
            how, files = targets.os_updates(h)
            self.assertEqual(how, "apt")
            self.assertIn('Automatic-Reboot "false"', files[1][1])
            script, service, timer = targets.window_files(h)
            self.assertEqual((script[4], service[0], service[3]), (targets.REBOOT_UNIT, targets.REBOOT_UNIT, ""))
            self.assertEqual((script[0], script[2], timer[3]), (targets.WINDOW_SCRIPT, 0o755, "kiwi-reboot-if-required.timer"))
            h.cfg["updates"]["enabled"] = False
            off, = targets.os_updates(h)[1]
            self.assertIn('Unattended-Upgrade "0"', off[1])
            self.assertEqual(roles.window_timer(h), (timer[3], "0"))

    def test_ucore_updates_the_existing_timer_before_the_script(self):
        from kiwiserver.targets.coreos import install
        h = self.host("ucore")
        with mock.patch.object(install, "window_files", side_effect=AssertionError("uCore supplies its own timer")):
            timer, script = targets.window_files(h)
        self.assertEqual(targets.os_updates(h), ("rpm-ostree", []))
        self.assertEqual((timer[3:], script[0], script[3:]), (("kiwi-staged-reboot.timer", ""), install.STAGED_REBOOT_SCRIPT, ("", "")))
        self.assertEqual(install.window_files(h), [timer, script])

    def test_live_image_has_no_local_os_update_or_timer(self):
        h = self.host("coreos-ram", ram={"scratch_disk": "/dev/vda"})
        self.assertEqual((targets.window_files(h), targets.os_updates(h), roles.window_timer(h)), ([], ("", []), ("", "1")))

    def test_coreos_normally_uses_zincati(self):
        h = self.host("coreos", updates={"enabled": False})
        self.assertEqual(targets.os_updates(h), ("", []))
        strategy, = targets.window_files(h)
        self.assertEqual((strategy[1], strategy[3]), ("[updates]\nenabled = false\n", "zincati.service"))

    def check_staged(self, host):
        from kiwiserver.targets.coreos import install
        self.assertEqual(targets.os_updates(host), ("instead-of-zincati", []))
        script, service, timer = targets.window_files(host)
        self.assertEqual((script[4], service[4], timer[4]), (install.ZINCATI_WINDOW, script[0], service[0]))
        self.assertEqual((script[3], service[3], timer[3]), ("", "", "kiwi-staged-reboot.timer"))

    def test_coreos_stages_for_rings_even_with_updates_off(self):
        self.check_staged(self.host("coreos", unlock={"rings": ["home"]}, updates={"enabled": False}))

    def test_coreos_stages_for_self_unlock(self):
        self.check_staged(self.host("coreos", unlock={"self": "updates"}))

    def test_coreos_stages_for_two_masters(self):
        with mock.patch.object(turns, "other", return_value="pear"):
            self.check_staged(self.host("coreos"))

    def test_coreos_stages_for_a_warm_standby(self):
        with mock.patch.object(partstandby, "kept", return_value=["app"]):
            self.check_staged(self.host("coreos"))

    def test_forwarded_ring_needs_an_opener_or_self_unlock(self):
        h = self.host("coreos", unlock={"rings": ["home"], "via": {"home": "http://127.0.0.1:7555"}})
        with mock.patch.object(unlock, "opened_unasked", return_value=False):
            self.assertEqual(roles.window_timer(h)[1], "-")
            h.cfg["unlock"]["self"] = "updates"
            self.assertEqual(roles.window_timer(h)[1], "1")
            h.cfg["unlock"]["threshold"] = "?"
            self.assertEqual(roles.window_timer(h)[1], "-")

    def test_only_the_live_system_needs_watching_including_inherited_settings(self):
        for s in targets.every():
            util.write_text(self.path, "defaults: {target: %s}\nhosts: {fig: {}}\n" % s.NAME)
            node = SimpleNamespace(fleet_path=self.path)
            self.assertEqual(control.Control.has_ram_masters(node), s.NAME == "coreos-ram")
            self.assertEqual(hasattr(s, "renewal"), s.NAME == "coreos-ram")
        with mock.patch.object(targets.get("debian"), "persistence", create=True):
            util.write_text(self.path, "hosts: {fig: {target: debian}}\n")
            self.assertTrue(control.Control.has_ram_masters(node))

    def test_watch_pins_the_host_before_the_first_probe_and_refreshes_only_if_due(self):
        h = self.host("coreos-ram")
        args = SimpleNamespace(hosts=[], ssh=None)
        with mock.patch.object(cli, "load", return_value=(h.fleet, {"bare": None}, {})), \
                mock.patch.object(roles, "resolve_settings"), mock.patch.object(cli.remote, "reach", return_value="ssh"), \
                mock.patch.object(targets.get(h.target), "persistence") as get:
            running = get.return_value
            running.state.return_value = "ready"
            running.keep_due.return_value = False
            cli._watch_once(args)
            self.assertEqual(running.mock_calls, [mock.call.pin_host(h.fleet, h), mock.call.state("ssh"), mock.call.keep_due(h.fleet, "fig")])
            running.keep_due.return_value = True
            cli._watch_once(args)
            running.save.assert_called_once_with(h.fleet, h, "ssh")

    def test_watch_timer_does_not_need_a_fleet_and_an_empty_selection_still_explains_why(self):
        args = SimpleNamespace(timer="off", fleet=self.path, hosts=[])
        with mock.patch.object(targets.watch_target(), "persistence") as get:
            cli.cmd_watch(args)
            get.return_value.watch_timer.assert_called_once_with(self.path, False)
        with mock.patch.object(cli, "load", return_value=(self.host("coreos").fleet, {}, {})), \
                self.assertRaises(util.KiwiError) as error:
            cli._watch_once(args)
        self.assertEqual(str(error.exception), "no coreos-ram machine to watch in %s" % self.path)

    def test_a_failed_copy_does_not_count_as_a_refresh(self):
        h = self.host("coreos-ram")
        live = targets.get(h.target).persistence()
        with mock.patch.object(cli.remote, "reach", return_value="ssh"), mock.patch.object(live, "keep") as keep:
            r = cli._renewal(h.fleet, h, None)
            keep.side_effect = util.KiwiError("incomplete")
            with self.assertRaisesRegex(util.KiwiError, "incomplete"):
                r.keep()
            self.assertTrue(live.keep_due(h.fleet, h.name))
            keep.side_effect = None
            keep.return_value = False       # unchanged, still a successful look
            r.keep()
            self.assertFalse(live.keep_due(h.fleet, h.name))

    def test_renewal_uses_the_targets_probe_and_keeps_incomplete_answers_distinct(self):
        h = self.host("coreos-ram")
        r = cli._renewal(h.fleet, h, None, reach=lambda h: "ssh")
        r.run = mock.Mock(return_value=b"image 45.20261201.3.0\n")
        with mock.patch.object(targets.get(h.target).renewal, "LOOK", "version\n"):
            self.assertEqual(r.look(), ("45.20261201.3.0", "unknown"))
            r.run.assert_called_once_with("ssh", "version\n" + cli.ram_t.STATE_PROBE)
        r.run.side_effect = OSError()
        self.assertEqual(r.look(), ("", "unreachable"))

    def test_renewal_needs_both_the_operation_and_the_provider_token(self):
        h = self.host("coreos", vps={"server": 7})
        system = targets.get(h.target)
        with mock.patch.object(system, "renewal", create=True):
            self.assertFalse(renew.can(h.fleet, h))
            util.write_text(h.fleet.resolve_path("secrets/netcup.token"), "{}")
            self.assertTrue(renew.can(h.fleet, h))
        self.assertFalse(renew.can(h.fleet, h))

    def test_newest_image_falls_back_to_the_machines_last_answer(self):
        h, now = self.host("coreos-ram", coreos={"stream": "testing"}), [0.0]
        renewal = targets.get(h.target).renewal

        def sleep(s):
            now[0] += s

        def ask(stream, timeout=20):        # an answer from second 40 of the second try on; without one it waits its time out
            now[0] += 0 if now[0] >= 1040 else timeout if slow else 0
            return "new" if now[0] >= 1040 else ""
        slow = False
        with mock.patch.object(cli.osimagemod, "latest", side_effect=ask), \
                mock.patch.object(cli.remote, "reach", return_value="ssh"), mock.patch.object(cli.remote, "run", return_value=b"daily\n") as run:
            for slow in (False, True):
                now[0], run.return_value = 0.0, b"daily\n"
                self.assertEqual(renewal.latest(h, sleep=sleep, clock=lambda: now[0]), ("testing", "daily"))
                self.assertTrue(59 <= now[0] <= 66, now[0])             # a minute, also when each question waits its time out
            run.reset_mock()
            now[0] = 1000.0
            self.assertEqual(renewal.latest(h, sleep=sleep, clock=lambda: now[0]), ("testing", "new"))
            run.assert_not_called()

    def test_a_daily_look_that_found_nothing_newer_names_the_image_that_runs(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        f, release = os.path.join(d, "os-image"), os.path.join(d, "os-release")
        util.write_text(release, 'OSTREE_VERSION="45.20261201.3.2"\n')
        script = targets.get("coreos-ram").renewal.DAILY_LOOK.replace("/etc/os-release", release) % {"newer": f}

        def said():
            return subprocess.check_output(["sh", "-c", script], text=True).strip()
        self.assertEqual(said(), "")                                    # no look yet
        util.write_text(f, "")
        self.assertEqual(said(), "45.20261201.3.2")
        os.utime(f, (time.time() - 3 * 86400,) * 2)
        self.assertEqual(said(), "")                                    # three days old: it says nothing
        util.write_text(f, "45.20261215.3.0\n")
        os.utime(f, (time.time() - 3 * 86400,) * 2)
        self.assertEqual(said(), "45.20261215.3.0")                     # a newer one stays newer

    def test_only_a_restored_copy_is_announced(self):
        h = self.host("coreos-ram")
        live = targets.get(h.target).persistence()
        with mock.patch.object(live, "put_back", side_effect=[False, True]) as restore, mock.patch.object(util, "say") as said:
            live.restore(h, "ssh")
            said.assert_not_called()
            live.restore(h, "ssh")
            said.assert_called_once_with("fig: its certificates are back from the network data")
            self.assertEqual(restore.call_args_list, [mock.call(h, "ssh")] * 2)

    def test_old_renewal_helpers_are_still_importable(self):
        image = targets.get("coreos-ram").renewal
        for name in ("room", "tidy", "stock_version", "STOCK", "STOCK_ROOM", "SPARE", "LOOK"):
            self.assertIs(getattr(renew, name), getattr(image, name))

    def test_firmware_uses_the_report_even_if_the_folder_would_say_otherwise(self):
        for s in targets.every():
            u = self.host(s.NAME).updates()
            with mock.patch.object(s, "firmware_restart", return_value=("fallback", False), create=True):
                self.assertEqual(firmware.restart(s.NAME, u), ("fallback", False))
                self.assertIn("LUKS password", firmware.restart(s.NAME, u, "key")[0])
                text, reboot = firmware.restart(s.NAME, u, "window rings")
                self.assertTrue(reboot)
                self.assertIn("Only when the Tang servers", text)

    def test_firmware_does_not_infer_a_staged_coreos_timer_from_the_rings(self):
        h = self.host("coreos", unlock={"rings": ["home"]})
        self.assertEqual(targets.os_updates(h)[0], "instead-of-zincati")
        expected = ("They are finished at its next reboot: its maintenance window reboots it for a new OS image only.", False)
        self.assertEqual(firmware.restart(h.target, h.updates()), expected)
        self.assertEqual(firmware.restart(h.target, h.updates(), "none"), expected)
        self.assertNotIn("new OS image", firmware.restart(h.target, dict(h.updates(), enabled=False))[0])

    def test_firmware_only_assumes_a_timer_when_the_machine_did_not_say(self):
        for name in ("debian", "armbian", "ucore", "coreos-ram", "unknown"):
            u = self.host(name).updates()
            self.assertEqual(firmware.restart(name, u)[1], name in ("debian", "armbian", "ucore"))
            self.assertFalse(firmware.restart(name, u, "none")[1])
            self.assertFalse(firmware.restart(name, dict(u, enabled=False), "window")[1])

    def test_firmware_prepares_both_old_restart_layouts_once_on_every_system(self):
        for s in targets.every():
            h = self.host(s.NAME)
            script = firmware.prepare_script(h)
            self.assertEqual(script.count(targets.window_restart_sh(h)), 2)
            self.assertLess(script.index("/staged-reboot.sh"), script.index(targets.REBOOT_UNIT))
            self.assertIn(targets.WINDOW_SCRIPT, script)

    def test_firmware_uses_the_hosts_restart_guards_for_each_old_layout(self):
        h = self.host("armbian")
        with mock.patch.object(targets.get("coreos"), "prepare_restart", return_value="staged\n") as staged, \
                mock.patch.object(targets.get("debian"), "prepare_restart", return_value="timer\n") as timer:
            self.assertTrue(firmware.prepare_script(h).endswith("staged\ntimer\n"))
            for repair in (staged, timer):
                repair.assert_called_once_with(targets.window_restart_sh(h))

    def test_rebuild_uses_the_folder_and_never_confirms_erasure(self):
        for s in targets.every():
            h = self.host(s.NAME, vps={"server": 7})
            self.assertEqual(recovery.rebuild_commands(h, "fleet"), "kiwi-server next fleet fig --install-again")
            h.cfg["vps"] = {}
            self.assertEqual(recovery.rebuild_commands(h, "fleet"), "kiwi-server build fleet fig\n"
                             "kiwi-server apply fleet fig --ssh %s@<its address> --new-host-key" % h.admin["user"])
            with mock.patch.object(s.recovery, "rebuild_commands", return_value="from the folder"):
                self.assertEqual(recovery.rebuild_commands(h, "fleet"), "from the folder")

    def test_rebuild_still_accepts_a_provider_record_without_a_target(self):
        host = SimpleNamespace(name="fig", provider=lambda: "netcup")
        self.assertEqual(recovery.rebuild_commands(host, "fleet"), "kiwi-server next fleet fig --install-again")

    def test_mixed_masters_keep_the_order_and_their_own_erase_warnings(self):
        fleet = config.Fleet(self.path, {"defaults": {"role": "master", "vps": {"server": 7}}, "hosts": {
            "fig": {"target": "coreos-ram"}, "kiwi": {"target": "debian"},
            "pear": {"target": "coreos-ram", "ram": {"scratch_disk": "/dev/vdb"}}}})
        report = recovery.cases(fleet, roles.discover(), None, {}, {}, "fleet")
        case = next(c for c in report if c["id"] == "master")
        text = case["you"]
        self.assertLess(text.index("kiwi: install it again"), text.index("Choose Install at netcup for fig"))
        self.assertIn("fig and pear runs in memory", case["by_itself"])
        fig, kiwi, pear = case["how"][1:]
        self.assertEqual(fig["info"], "It starts from its OS image in RAM and its disk stays as it is.")
        self.assertEqual(kiwi["info"], "Everything on that server is erased.")
        self.assertEqual(pear["info"], "It starts from its OS image in RAM. The scratch disk /dev/vdb is erased at every boot.")
        self.assertEqual(pear["info"], recovery.providers.ram_boot("/dev/vdb"))
        self.assertIn(pear["info"], text)

    def test_watch_check_prefers_control_when_a_timer_also_runs(self):
        h = self.host("coreos-ram", role="master")
        with mock.patch.object(recovery.backupmod, "_user_units", return_value=self.dir):
            def check(control=False):
                hosts = {"node": SimpleNamespace(modules=["control"])} if control else {}
                checks = recovery.master_checks(h.fleet, roles.discover(), hosts, {}, "fleet")
                return next(c for c in checks if c["id"] == "master-watch:fig")
            self.assertFalse(check()["ok"])
            util.write_text(os.path.join(self.dir, cli.ram_t._unit(self.path) + ".timer"), "")
            self.assertIn("this controller's timer", check()["text"])
            self.assertIn("the control node", check(True)["text"])

    def test_runbook_asks_the_folder_for_both_the_row_and_the_action(self):
        for name in ("coreos", "ucore"):
            h = self.host(name, runbook=[{"case": "update-failed", "do": "roll-back"}])
            s = targets.get(name)
            with mock.patch.object(s, "ROLLBACK", False):
                self.assertIsNone(runbook.for_machine(h)["update-failed"])
                self.assertEqual(runbook.machine_lines(h, {}), [])
            with mock.patch.object(s.rollback, "row", return_value="from the folder"):
                self.assertEqual(runbook.machine_lines(h, {}), ["from the folder"])

    def test_unsupported_rollback_never_selects_a_later_rule_or_restarts_a_live_image(self):
        for name in ("debian", "armbian", "coreos-ram", "unknown"):
            h = self.host(name, runbook=[{"case": "update-failed", "do": "roll-back"}, {"case": "update-failed", "do": "tell"}])
            self.assertIsNone(runbook.for_machine(h)["update-failed"])
            sent = mock.Mock()
            self.assertEqual(runbook.after_apply(h.fleet, h, "ssh", lambda h: ("", None), had=True, runner=sent), [])
            sent.assert_called_once_with("ssh", runbook.REMOVE)

    def test_a_zero_try_rollback_is_still_written_but_promises_no_action(self):
        for name in ("coreos", "ucore"):
            h = self.host(name, runbook=[{"case": "update-failed", "do": "roll-back", "tries": 0, "after": 0}])
            self.assertEqual(runbook.machine_lines(h, {}), [("-", "update-failed", "roll-back", 0, 0)])
            self.assertEqual(runbook.acting(h, {})["update-failed"]["do"], "none")

    def test_local_rollback_installs_the_folders_update_hold(self):
        for name in ("coreos", "ucore"):
            h = self.host(name, runbook=[{"case": "update-failed", "do": "roll-back"}])
            sent = mock.Mock()
            with mock.patch.object(targets.get(name).rollback, "HOLD", "hold updates here\n"), mock.patch.object(util, "say"):
                runbook.after_apply(h.fleet, h, "ssh", lambda h: ("", None), runner=sent)
            self.assertIn("hold updates here\n", sent.call_args.args[1])

    def test_the_same_program_is_sent_even_when_only_a_disk_rule_runs(self):
        for s in targets.every():
            h = self.host(s.NAME, runbook=[{"case": "disk-full", "do": "prune-images"}])
            sent = mock.Mock()
            with mock.patch.object(util, "say"):
                runbook.after_apply(h.fleet, h, "ssh", lambda h: ("", None), runner=sent)
            script = sent.call_args.args[1]
            self.assertIn("rpm-ostree rollback", script)
            self.assertIn(runbook.NO_HOLD, script)
            self.assertNotIn(runbook.HOLD, script)
