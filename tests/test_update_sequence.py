"""Run careful apply with the fake networks used for the master and RAM-image tests."""
import contextlib
import os
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from kiwiserver import careful, cli, renew, util
from kiwiserver.targets.coreos_ram import renewal
import test_masters_in_turn as masters
import test_reboot_several as reboot
import test_renew as images


class Sequence(unittest.TestCase):
    def network(self, case):
        # Reuse the CLI and its fake transports without rediscovering the fixture's tests.
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.addCleanup(case.tearDown)
        return case


class CarefulApply(Sequence):
    def setUp(self):
        self.net = self.network(masters.TestUpdateTakesThemInTurn())
        self.enterContext(mock.patch.object(careful, "needs_restart", return_value=(False, "")))

    def apply(self, *names):
        return self.net.run_cli("apply", self.net.f.path, "--careful", "--reboot",
                                *(names or ("gate", "gate-b")))

    def test_outdated_copy_never_sends_the_role(self):
        with mock.patch.object(cli, "refuse_older_copy", side_effect=util.KiwiError("obsolete copy")):
            rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("obsolete copy", err)
        self.assertFalse(any(event.startswith("role ") for event in self.net.events))

    def test_new_mesh_outage_stops_before_second_master(self):
        self.net.asked = ([], True)

        def answer(host, target, names, script=None, wait=careful.WAIT, **kwargs):
            return ["vault.home:000"] if script == careful.MESH_SCRIPT and wait else []

        self.net.said = answer
        with mock.patch.object(careful, "names_through", return_value=["vault.home"]):
            rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("vault.home", err)
        self.assertNotIn("role gate-b", self.net.events)

    def test_a_container_failure_stops_the_update(self):
        self.net.said = lambda *a, **k: ["vault:unhealthy"]
        rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("vault", err)
        self.assertNotIn("role gate-b", self.net.events)

    def test_failed_role_stops_before_service_checks(self):
        self.net.agent = mock.Mock(side_effect=util.KiwiError("role failed"))
        self.net.said = mock.Mock(return_value=[])
        rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("Not touched: gate-b", err)
        self.net.said.assert_not_called()
        self.assertNotIn("role gate-b", self.net.events)

    def test_unreachable_master_stays_out_for_this_run(self):
        self.net.away.add("gate")
        with mock.patch.object(careful, "look", return_value=""):
            rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("only master left", err)
        self.assertNotIn("role gate-b", self.net.events)

    def test_detached_control_node_is_not_rebooted(self):
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "gate"}), \
                mock.patch.object(careful, "needs_restart", return_value=(False, "")) as probe:
            rc, _, err = self.apply("gate")
        self.assertEqual(rc, 0, err)
        probe.assert_not_called()

    def test_no_promise_of_a_window_when_updates_are_off(self):
        with mock.patch.dict(os.environ, KIWI_CONTROL_HOST="gate"), \
                mock.patch.object(type(self.net.f.hosts["gate"]), "updates", return_value={"enabled": False, "time": "03:30", "days": [], "length_minutes": 90}):
            rc, out, err = self.apply("gate")
        self.assertEqual(rc, 0, err)
        self.assertNotIn("it waits for its maintenance window", out)
        self.assertIn("Reboot", out)

    def plan(self, needs=True, reason=""):
        self.enterContext(mock.patch.object(careful, "needs_restart", return_value=(needs, "boot")))
        self.enterContext(mock.patch.object(cli, "self_unlock_for_update", return_value=True))
        self.enterContext(mock.patch.object(cli, "planned_open", return_value=True))
        self.guard = self.enterContext(mock.patch.object(careful, "kept_from_restart", return_value=reason))
        self.restart = self.enterContext(mock.patch.object(careful, "restart_and_wait"))
        self.close = self.enterContext(mock.patch.object(cli, "planned_over"))
        self.disarm = self.enterContext(mock.patch.object(cli, "self_unlock_over"))
        self.health = self.enterContext(mock.patch.object(careful, "unwell", return_value=[]))

    def test_no_pending_restart(self):
        self.plan(needs=False)
        rc, _, err = self.apply("gate")
        self.assertEqual(rc, 0, err)
        self.restart.assert_not_called()

    def test_the_last_master_restarts_on_a_persons_word_and_it_is_said(self):
        self.plan()
        self.net.away.add("gate")
        rc, out, err = self.apply("--update", "gate-b")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("update gate-b", self.net.events)
        self.assertIn("gate-b: update complete", out)
        self.assertIn("gate-b is the only master left (gate is unreachable). The VPN is down until it is back", err)
        self.restart.assert_called_once()

    def test_held_restart_revokes_temporary_unlocks(self):
        self.plan(reason="backup running")
        _, out, _ = self.apply("gate")
        self.assertIn("backup running", out)
        self.guard.assert_called_once()
        self.restart.assert_not_called()
        self.close.assert_called_once()
        self.disarm.assert_called_once()

    def test_a_late_hold_is_reported_without_waiting_for_a_reboot(self):
        self.plan()
        self.restart.side_effect = careful.RestartHeld("its backup runs")
        _, out, _ = self.apply("gate")
        self.assertIn("its backup runs: not rebooted", out)
        self.health.assert_not_called()
        self.disarm.assert_called_once()
        self.close.assert_called_once()

    def test_timeout_keeps_both_unlock_windows(self):
        self.plan()
        self.restart.side_effect = util.KiwiError("not back")
        with mock.patch.object(careful, "unclaim") as release:
            rc, _, err = self.apply()
        release.assert_not_called()
        self.assertEqual(rc, 1)
        self.assertIn("not back", err)
        self.disarm.assert_not_called()
        self.close.assert_not_called()
        self.assertNotIn("role gate-b", self.net.events)

    def test_only_a_refusal_closes_the_windows_on_connection_failure(self):
        self.plan()
        for status, unopened, closes in ((255, False, False), (255, True, True), (1, False, True)):
            error = util.KiwiError("SSH stopped")
            error.status, error.unopened = status, unopened
            self.restart.side_effect = error
            self.close.reset_mock()
            self.disarm.reset_mock()
            with self.subTest(status=status, unopened=unopened):
                self.assertEqual(self.apply("gate")[0], 1)
                self.assertEqual(self.close.called, closes)
                self.assertEqual(self.disarm.called, closes)

    def test_success_ends_both_windows_but_interruption_does_not(self):
        self.plan()
        rc, _, err = self.apply("gate")
        self.assertEqual(rc, 0, err)
        self.restart.side_effect = KeyboardInterrupt
        self.assertEqual(self.apply("gate")[0], 130)
        self.close.assert_called_once()
        self.disarm.assert_called_once()

    def test_cancellation_while_opening_tang_disarms_self_unlock(self):
        self.plan()
        with mock.patch.object(cli, "planned_open", side_effect=KeyboardInterrupt):
            self.assertEqual(self.apply("gate")[0], 130)
        self.disarm.assert_called_once()

    def test_cancellation_while_reading_the_planned_end_closes_both_windows(self):
        self.plan()
        read = cli.fleet_state
        opened = False

        def start(*args):
            nonlocal opened
            opened = True
            return True

        def state(fleet):
            nonlocal opened
            if opened:
                opened = False
                raise KeyboardInterrupt
            return read(fleet)

        with mock.patch.object(cli, "planned_open", start), mock.patch.object(cli, "fleet_state", state):
            self.assertEqual(self.apply("gate")[0], 130)
        self.close.assert_called_once()
        self.disarm.assert_called_once()

    def test_a_tang_server_whose_reply_is_lost_does_not_stay_open(self):
        """Each Tang server is asked on its own, and its error is kept there: `let` says nobody answered. One may have heard it."""
        from kiwiserver import tangkeys, unlock, util
        h, state = types.SimpleNamespace(name="lime", cfg={"unlock": {"minutes": 5}}), {}
        fleet = types.SimpleNamespace(select=lambda names: [h])
        with mock.patch.object(cli, "unlock_order", return_value=["lime"]), mock.patch.object(cli, "_window_lock", lambda *a: contextlib.nullcontext()), \
                mock.patch.object(cli, "change_state", lambda f, change: change(state)), mock.patch.object(unlock, "wanted", return_value=True), \
                mock.patch.object(tangkeys, "let", return_value={"lime": []}) as let, mock.patch.object(tangkeys, "shut", return_value={}) as shut, \
                self.assertRaises(util.KiwiError):
            cli.unlock_disks(fleet, {}, ["lime"], planned=True)
        self.assertEqual(shut.call_args.kwargs["until"], let.call_args.kwargs["until"])
        self.assertFalse(state.get("unlock_planned"))

    def test_a_planned_restart_needs_two_tang_servers_even_on_one_machine(self):
        from kiwiserver import tangkeys
        fleet = self.net.f
        h, server = fleet.hosts["gate"], fleet.hosts["gate-b"]
        h.cfg["unlock"].update(at_boot="planned", rings=["home", "infra"], threshold=2)
        servers = {"home": (server, 7500), "infra": (server, 7501)}
        calls = []

        def ask(machine, ring, action, names, *args):
            calls.append((ring, action, names))
            if ring == "infra" and action.startswith("open:"):
                raise util.KiwiError("no answer")
        with mock.patch.object(cli.unlock, "ring_servers", return_value=servers), mock.patch.object(tangkeys, "ask", ask):
            opened = cli.planned_open(fleet, {}, None, h)
        self.assertFalse(opened)
        self.assertEqual(careful.kept_from_restart(h, opened=opened), careful.PERSON)
        until = next(action.split(":")[1] for ring, action, names in calls if ring == "home" and action.startswith("open:"))
        self.assertIn(("home", "open:" + until, ["gate"]), calls)      # its emergency key stays closed
        self.assertIn(("home", "close:" + until, ["gate"]), calls)
        self.assertFalse(cli.fleet_state(fleet).get("unlock_planned"))
        with mock.patch.object(cli.unlock, "ring_servers", return_value=servers), mock.patch.object(tangkeys, "ask"):
            self.assertTrue(cli.planned_open(fleet, {}, None, h))
        # nobody forwards the controller's own Tang server then: the two others are both needed
        h.cfg["unlock"]["rings"] = ["operator", "home", "infra"]
        with mock.patch.object(cli.unlock, "ring_servers", return_value=servers), mock.patch.object(tangkeys, "ask", ask):
            self.assertFalse(cli.planned_open(fleet, {}, None, h))

    def test_error_opening_a_planned_restart_takes_back_its_minutes(self):
        from kiwiserver import tangkeys
        fleet = self.net.f
        h = fleet.hosts["gate"]
        h.cfg["unlock"] = {}
        state = {}
        with mock.patch.object(cli.unlock, "wanted", return_value=True), mock.patch.object(tangkeys, "acts", return_value="planned"), \
                mock.patch.object(cli.unlock, "ring_servers", return_value={}), mock.patch.object(cli, "change_state", lambda f, change: change(state)), \
                mock.patch.object(cli, "fleet_state", lambda f: state), \
                mock.patch.object(tangkeys, "let", side_effect=util.KiwiError("lost reply")), mock.patch.object(tangkeys, "shut", return_value={}) as shut:
            self.assertFalse(cli.planned_open(fleet, {}, None, h))
        self.assertFalse(state.get("unlock_planned"))
        self.assertEqual([c.args for c in shut.call_args_list], [(fleet, {}, [h.name])])

    def test_guard_error_closes_both_temporary_unlocks(self):
        self.plan()
        self.guard.side_effect = util.KiwiError("lost contact")
        rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("lost contact", err)
        self.restart.assert_not_called()
        self.close.assert_called_once()
        self.disarm.assert_called_once()

    def test_unwell_after_restart_stops_next_master(self):
        self.plan()
        self.health.return_value = ["dns:down"]
        rc, _, err = self.apply()
        self.assertEqual(rc, 1)
        self.assertIn("dns:down", err)
        self.close.assert_called_once()
        self.assertNotIn("role gate-b", self.net.events)


class RamApply(Sequence):
    def setUp(self):
        self.net = self.network(images.TestUpdateNetwork())

    def test_watch_keeps_the_turn_until_the_booted_image_is_well(self):
        for phase, bad in (("boot", ["dns:down"]), ("boot", []), ("return", ["dns:down"]), ("return", [])):
            with self.subTest(phase=phase, bad=bad):
                net = self.network(images.TestUpdateNetwork())
                net.broken_off()
                if phase == "boot":
                    net.look(1)
                else:
                    net.w["gate"].power_on, net.w["gate"].role = True, False
                    cli.change_state(net.f, lambda st: st[renew.KEY]["gate"].update(phase="return"))
                with mock.patch.object(careful, "unwell", return_value=bad) as well, mock.patch.object(careful, "unclaim") as release:
                    said = net.look(1)
                self.assertIn("gate: role", net.log, said)
                self.assertTrue(well.called)
                self.assertEqual(release.called, not bad)

    def test_interrupted_image_change_keeps_its_turn(self):
        for watch in (True, False):
            with self.subTest(watch=watch), mock.patch.object(careful, "unclaim") as release:
                net = self.net if watch else self.network(images.TestUpdateNetwork())
                net.broken_off()
                net.w["gate"].power_on = True
                with mock.patch.object(net.w["gate"], "power", side_effect=KeyboardInterrupt) as off:
                    if watch:
                        with self.assertRaises(KeyboardInterrupt):
                            net.look(1)
                    else:
                        self.assertEqual(net.update()[0], 130)
                off.assert_called_once()
                release.assert_not_called()

    def test_failed_role_on_new_image_reaches_the_image_updater(self):
        def switch(args, fleet, roles, modules, renderer, host, send, well, ready):
            with mock.patch.object(self.net.w["gate"], "send", side_effect=util.KiwiError("role failed")):
                with self.assertRaisesRegex(util.KiwiError, "its role failed"):
                    send()
            raise util.KiwiError("rollback required")

        with mock.patch.object(cli, "renew_image", switch):
            rc, _, err = self.net.update("gate")
        self.assertEqual(rc, 1)
        self.assertIn("rollback required", err)

    def test_a_refused_turn_on_the_new_image_is_no_failed_boot(self):
        def switch(args, fleet, roles, modules, renderer, host, send, well, ready):
            with mock.patch.object(careful, "claim", side_effect=util.KiwiError("gate could not claim its turn")):
                send()
        with mock.patch.object(cli, "renew_image", switch):
            rc, _, err = self.net.update()
        self.assertEqual(rc, 1)
        self.assertIn("gate could not claim its turn. Stopped here. Not touched: gate-b", err)

    def test_resume_blocked_leaves_peer_up(self):
        self.net.broken_off()
        self.net.w["gate"].power_on = True  # reachable again, but its interrupted change still has no owner here
        with mock.patch.object(cli, "finish_image", side_effect=renew.NotNow("provider busy")):
            rc, _, err = self.net.update()
        self.assertEqual(rc, 1)
        self.assertIn("only master left", err)
        self.assertEqual(self.net.log, [])

    def test_rollback_on_resume_stops_the_update(self):
        self.net.broken_off()
        with mock.patch.object(cli, "finish_image", return_value=("back", "no VPN")):
            rc, _, err = self.net.update()
        self.assertEqual(rc, 1)
        self.assertIn("no VPN", err)
        self.assertIn("Not touched: gate-b", err)
        self.assertEqual(self.net.log, [])

    def test_a_master_back_on_the_old_image_stops_the_update_while_its_containers_wait(self):
        """ImagesWaiting says nothing about the OS image: the one that did not work on this master must not reach the other one."""
        def fell_back(args, fleet, *_a, **_k):
            cli.change_state(fleet, lambda s: s.setdefault(renew.KEY, {}).__setitem__("gate", {"phase": "return", "why": "no VPN"}))
            raise renew.ImagesWaiting("gate")

        for name in ("renew_image", "finish_image"):
            with self.subTest(name), mock.patch.object(cli, name, fell_back):
                if name == "finish_image":
                    self.net.broken_off()
                self.net.log.clear()
                rc, _, err = self.net.update()
                self.assertEqual(rc, 1)
                self.assertIn("no VPN", err)
                self.assertIn("Not touched: gate-b", err)
                self.assertFalse([x for x in self.net.log if x.startswith("gate-b")], self.net.log)

    def test_new_outage_after_image_check_stops_next_master(self):
        def switch(args, fleet, roles, modules, renderer, host, send, well, ready):
            well()
            return True

        with mock.patch.object(cli, "renew_image", switch), \
                mock.patch.object(careful, "unwell", side_effect=[[], ["new outage"], [], []]):
            rc, _, err = self.net.update()
        self.assertEqual(rc, 1)
        self.assertIn("new outage", err)
        self.assertEqual(self.net.log, ["gate: role"])

    def test_another_process_holds_the_image_lock(self):
        with renew.alone(self.net.f, "gate") as acquired:
            self.assertTrue(acquired)
            rc, _, err = self.net.update("gate")
            self.assertEqual(rc, 1)
            self.assertIn("being changed already", err)
            self.assertEqual(self.net.log, ["gate: role"])
            self.net.broken_off()
            self.net.log.clear()
            rc, _, err = self.net.update("gate")
            self.assertEqual(rc, 1)
            self.assertIn("being changed already", err)
            self.assertEqual(self.net.log, [])

    def test_cached_image_is_older_than_advertised(self):
        with mock.patch.object(renewal, "stock_version", return_value=images.OLD):
            rc, out, err = self.net.update("gate")
        self.assertEqual(rc, 75, err)       # (its OS image waits: "waits", not "done" and not "failed")
        self.assertIn("cannot be fetched yet", out + err)
        self.assertEqual(self.net.log, ["gate: role"])


class RestartCommand(Sequence):
    def test_batch_preview_and_ssh_override_never_reboot(self):
        net = self.network(reboot.TestTheCommand())
        fleet = net.network()
        with mock.patch.object(careful, "reboot") as restart:
            args = ["power", fleet.path, "quince", "papaya", "restart", "--yes"]
            rc, _, err = net.run_cli(*args, "--dry-run")
            self.assertEqual(rc, 0, err)
            restart.assert_not_called()
            rc, _, err = net.run_cli(*args, "--ssh", "core@quince")
            self.assertEqual(rc, 1)
            self.assertIn("exactly one machine", err)
            restart.assert_not_called()


class ScheduledImage(Sequence):
    def test_paused_or_queued_network_never_starts_an_image(self):
        net = self.network(images.TestInItsWindow())
        net.now[0] = net.sunday
        with mock.patch.object(net.c, "restored", return_value={"pending": True}):
            self.assertIsNone(net.tick())
        net.c._queue = [{"id": "job"}]
        self.assertIsNone(net.tick())
        net.c._queue.clear()
        self.assertEqual(net.tick(), "job")

    def test_away_machine_with_stale_image_facts(self):
        net = self.network(images.TestInItsWindow())
        del net.rows["gate-b"]["facts"]["image"]
        net.rows["gate"]["state"] = "down"
        self.assertIsNone(net.tick(1))
        net.rows["gate"]["state"] = "ok"
        self.assertEqual(net.tick(), "job")
