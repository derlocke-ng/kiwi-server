"""Disk unlock reports, from synthetic boot evidence to the shared page and app rows."""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from test_kiwiserver import Base
from test_app_changes import window_part
import test_bootopen
import test_unlock_set
from kiwiserver import bootopen, bootrelay, control, luks, remote, selfunlock, ui, unlock, util


class TestBootEvidence(unittest.TestCase):
    def setUp(self):
        self.boot = dict(at=1000, took=60, opened=1030, clevis=True, key="", kept=True, full=False, sure=True)

    def test_tang_opener_is_evidence_without_a_server_log(self):
        boot = {**self.boot, "key": "opener", "from": "192.0.2.3"}
        result = bootopen.resolve(boot, {"opener": ("tang", "lime")}, bound=["home"], tpm=True)
        self.assertEqual((result["how"], result["by"]), ("tang", ["lime"]))

    def test_unconfirmed_timestamp_does_not_identify_clevis(self):
        report = test_bootopen.boot(said="unknown 20")
        self.assertFalse(report["sure"])
        self.assertFalse(report["clevis"])

    def test_session_ending_two_minutes_before_handover(self):
        start = test_bootopen.START
        # The Dropbear log starts four seconds into a 300-second boot.
        for end, expected in [(175, ""), (176, test_bootopen.PRINT)]:
            with self.subTest(end=end):
                report = test_bootopen.boot([test_bootopen.login(start + 10), test_bootopen.bye(start + end)],
                                            took=300, uptime=400)
                self.assertEqual(report["key"], expected)

    def test_tang_clock_window_includes_both_ends(self):
        for at, accepted in [(999, False), (1000, True), (1045, True), (1046, False)]:
            with self.subTest(at=at):
                result = bootopen.resolve(self.boot, {}, bound=["home"], answers=[("lime", "home", at)])
                if accepted:
                    self.assertIsNotNone(result)
                    self.assertEqual(result["by"], ["lime"])
                else:
                    self.assertIsNone(result)

    def test_two_reports_for_one_ring_do_not_complete_the_picture(self):
        answers = [("lime", "home", 1029), ("fig", "home", 1030)]
        self.assertIsNone(bootopen.resolve(self.boot, {}, bound=["home", "work"], threshold=2, answers=answers))

    def test_tang_over_ssh_counts_towards_two_replies(self):
        boot = {**self.boot, "key": "opener", "from": "192.0.2.3"}
        known = {"opener": ("tang", "lime")}
        result = bootopen.resolve(boot, known, bound=["home", "work"], threshold=2,
                                  answers=[("fig", "work", 1030)], tpm=True)
        self.assertIsNotNone(result)
        self.assertEqual(result["how"], "tang")

    def test_incomplete_evidence_with_tpm_does_not_imply_console(self):
        boot = dict(self.boot, clevis=False, sure=False, opened=None)
        self.assertEqual(bootopen.resolve(boot, {}, tpm=True)["how"], "unknown")

    def test_unlock_time_must_belong_to_this_start(self):
        for at, expected in [(939, False), (940, True), (1180, True), (1181, False)]:
            with self.subTest(at=at):
                self.assertEqual(bootopen.here(self.boot, at), expected)

    def test_reachability_notice_includes_clock_tolerance(self):
        report = {"at": 940, "how": "console"}
        self.assertIn("Unlocked at its console", bootopen.told(report, since=1000, now=1100))
        self.assertEqual(bootopen.told(report, since=1001, now=1100), "")


class TestSelfUnlockReports(unittest.TestCase):
    def test_refusal_explains_that_a_slot_is_left(self):
        message = selfunlock._refused("no bind left\n")
        self.assertIn(selfunlock.WHY_NOT["bind"], message)
        self.assertIn(selfunlock.LEFT, message)
        self.assertNotIn(selfunlock.LEFT, selfunlock._refused("no bind\n"))

    def test_undated_report_cannot_end_an_update_window(self):
        self.assertFalse(selfunlock.ended(b"self_unlock=on 1500 update\n", b"self_unlock=\n"))

    def test_start_marker_from_before_the_window_is_not_a_new_restart(self):
        earlier = b"self_started=restart\nself_unlock=on 1500 restart\n"
        self.assertTrue(selfunlock.ended(earlier, b"now=1501\nself_started=restart\n"))

    def test_expiry_tolerance_is_one_minute(self):
        earlier = b"self_unlock=on 1500 restart\n"
        self.assertFalse(selfunlock.ended(earlier, b"now=1439\n"))
        self.assertTrue(selfunlock.ended(earlier, b"now=1440\n"))

    def test_reported_ram_system_even_if_configured_for_disk(self):
        why = selfunlock.cannot("by itself", {"encryption": "ram", "tpm2": True})
        self.assertIn("RAM", why)

    def test_updates_enabled_between_windows(self):
        machine = dict(name="fig", way="by itself", self_unlock={"can": True, "updates": True})
        row, = ui.self_unlock_rows(machine)
        self.assertEqual(row["value"], "For updates")
        self.assertFalse(row["expand"][0]["switch"]["on"])


class TestDataDiskReports(unittest.TestCase):
    def open_report(self, output):
        host = SimpleNamespace(name="fig", target="debian", cfg={"debian": {"encrypt": True}, "unlock": {}})
        with mock.patch.object(luks, "current_key", return_value="example"), \
                mock.patch.object(luks, "earlier_keys", return_value=[]), \
                mock.patch.object(luks, "aside_keys", return_value=[]), \
                mock.patch.object(remote, "run", return_value=output), mock.patch.object(util, "say") as say:
            count = unlock.open_data(host, "unused")
        return count, [call.args[0] for call in say.call_args_list]

    def test_new_disk_open_but_mount_pending(self):
        count, lines = self.open_report(b"data /mnt/data opened 0\nnow /mnt/data open new\n")
        self.assertEqual(count, 1)
        self.assertIn("the next apply mounts it", lines[0])

    def test_an_open_disk_does_not_hide_another_disks_error(self):
        for state, reason in [(b"missing", "is not there"), (b"unmounted", "is open and does not mount")]:
            with self.subTest(state=state), self.assertRaisesRegex(util.KiwiError, "/mnt/b " + reason):
                self.open_report(b"data /mnt/a opened 0\nnow /mnt/a ok tang\nnow /mnt/b " + state + b" tang\n")


class TestRestartForecast(Base):
    def picture(self, rings, stopped=False, new=()):
        fleet = test_unlock_set.network(self, lychee={"rings": rings})
        if stopped:
            fleet.hosts["lime"].role_settings_raw["tang"]["stopped"] = ["home"]
        return {r["name"]: r for r in unlock.picture(fleet, self.roles, self.ms, new=new)}

    def test_password_only_and_controller_only_need_a_person(self):
        for rings in ([], ["operator"]):
            with self.subTest(rings=rings):
                self.assertEqual(self.picture(rings)["lychee"]["power_cut"], "you")

    def test_stopped_server_cannot_open_a_disk_on_its_own(self):
        self.assertEqual(self.picture(["home"], stopped=True)["lychee"]["power_cut"], "you")

    def test_shutdown_warning_counts_only_running_alternatives(self):
        for stopped in (False, True):
            with self.subTest(stopped=stopped):
                rows = self.picture(["infra", "home"], stopped=stopped)
                infra, = rows["papaya"]["serves"]
                self.assertEqual("lychee" in infra["alone"], stopped)

    def test_uninstalled_server_and_the_machine_that_needs_it(self):
        rows = self.picture(["home"], new=["lime"])
        server = rows["lime"]
        self.assertEqual((server["line"], server["power_cut"]), ("Not installed yet", ""))
        self.assertNotIn("serves", server)
        self.assertEqual(rows["lychee"]["line"], "Once lime is installed")


class TestRestartWords(unittest.TestCase):
    def test_uninstalled_fleet_is_not_ready(self):
        self.assertEqual(unlock.summary([{"name": "lime", "new": True}])[0], "new")

    def test_plain_disk_and_console_only_are_distinct(self):
        row = dict(rings=[], over_ssh=False)
        self.assertEqual(unlock.by(dict(row, way="not encrypted")), ("", "Not encrypted"))
        self.assertEqual(unlock.by(dict(row, way="by a person")), ("LUKS password", "Typed at its screen"))

    def test_automatic_tang_over_a_tunnel(self):
        row = dict(way="by itself", tunnel=True, rings=[{"server": "lime"}])
        self.assertIn("by tunnel", unlock.line(row))

    def test_partial_threshold_and_emergency_exception(self):
        self.assertIn("2 needed", unlock.needed(["lime", "fig", "plum"], 2))
        self.assertIn("after Unlock disk any one", unlock.more({"emergency": True}))

    def test_cli_prints_pause_warning(self):
        lines = []
        unlock.say_picture([dict(name="fig", line="By you", paused=True, power_cut="you")], out=lines.append)
        self.assertTrue(any("Automatic unlock is paused" in line for line in lines))

    def test_blocked_restart_warns_on_network_and_machine(self):
        machine = dict(name="fig", power_cut="waits", attention=True, rings=[], way="by itself", chip="Tang", line="Tang")
        report = unlock.summary([machine])
        self.assertIn("fig waits for you", report[1])
        parts = ui.nbde([machine], report)["parts"]
        for group in parts[:2]:
            icon = group["rows"][0].get("icon")
            self.assertIsNotNone(icon)
            self.assertEqual(icon[1], "warn")


class TestUnlockDetails(unittest.TestCase):
    def test_failed_boot_key_lookup_is_not_an_all_clear(self):
        part, = ui.boot_key_place("fig", {"error": "No reply"})["parts"]
        self.assertEqual((part["kind"], part["title"], part.get("level")), ("banner", "No reply", "bad"))

    def test_an_unreadable_answer_is_not_an_all_clear(self):
        """A lookup that ends well with half an answer said "Nothing to accept" and "Nothing to allow", with an OK icon."""
        me = SimpleNamespace(locked=lambda: False, kiwi=["kiwi-server"], fleet_path="/n/fleet.yaml", fleet_dir="/", _env=dict)
        for look in (control.Control.boot_key, control.Control.new_addresses):
            for broken in ("{", "", "null", "[]", '{"other":1}', '{"asks":[{}],"allowed":[],"silent":[]}', '{"fingerprint":"x"}'):
                with self.subTest(look=look, broken=broken), mock.patch.object(control.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, broken, "")):
                    self.assertIn("could not be read", look(me, "lime")["error"])
        with mock.patch.object(control.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "{}", "")):
            self.assertEqual(control.Control.boot_key(me, "lime"), {})
            self.assertIn("error", control.Control.new_addresses(me, "lime"))

    def test_window_reports_bad_replies_and_silent_masters(self):
        w = SimpleNamespace(cli="kiwi-server", doc=SimpleNamespace(path="fleet.yaml"), toast=mock.Mock())
        ns = dict(json=json, uimod=ui, GLib=SimpleNamespace(idle_add=lambda fn, *args: fn(*args)),
                  threading=SimpleNamespace(Thread=lambda target, daemon: SimpleNamespace(start=target)))
        for method in ("boot_key_ask", "new_address_ask"):
            ask = window_part(method, ns)
            for reply in ("", "null", "[]", '{"other":1}', '{"asks":[null],"allowed":[],"silent":[]}'):
                with self.subTest(method=method, reply=reply):
                    ns["run_cli"] = lambda *a, **k: (0, reply, "")
                    ask(w, "fig")
                    self.assertIn("could not", w.toast.call_args.args[0])
        ns["run_cli"] = lambda *a, **k: (0, '{"asks":[],"allowed":[],"silent":["lime"]}', "")
        ask(w, "fig")
        self.assertIn("lime", w.toast.call_args.args[0])

    def test_failed_second_scan_does_not_clear_an_unknown_boot_key(self):
        with mock.patch.object(unlock, "boot_key_unknown", return_value="192.0.2.1"), mock.patch.object(unlock, "ssh_port", return_value=22):
            for rc, out in ((1, b""), (0, b""), (0, b"host ssh-ed25519 broken")):
                with self.subTest(rc=rc, out=out), self.assertRaises(util.KiwiError):
                    unlock.boot_key_seen(SimpleNamespace(name="fig"), runner=lambda *a, **k: subprocess.CompletedProcess([], rc, out))

    def test_a_broken_gate_record_makes_just_that_master_silent(self):
        masters = [SimpleNamespace(name=n) for n in ("plum", "lime")]
        with mock.patch.object(bootrelay, "carriers", return_value=masters), mock.patch.object(bootrelay, "_masters", return_value=[]), \
                mock.patch.object(bootrelay, "participants", return_value={}):
            for line in ("knock fig", "open fig 192.0.2.1,oops", "seen fig bad 1", "more fig 4"):
                got = bootrelay.dials(None, {"plum": ("now 500\n" + line, 500), "lime": ("now 500", 500)}, now=500)
                self.assertEqual(got["silent"], ["plum"], line)

    def test_readable_tang_keys_take_priority_over_provider_notice(self):
        server = dict(ring="home", on=True, unlocks=["fig"], plain=True, rented=True)
        row, = ui.tang_rows([dict(name="lime", serves=[server])])
        self.assertIn("icon", row)
        self.assertEqual(row["icon"][1], "warn")
        self.assertIn("Tang keys are readable", row["info"])

    def test_quorum_and_reboot_on_tang_loss(self):
        machines = [dict(name="lime", serves=[{"ring": "home"}]), dict(name="fig", serves=[{"ring": "work"}])]
        m = dict(name="plum", target="debian", way="by itself", threshold=2, leash_min=10,
                 rings=[dict(ring="home", server="lime", on=False), dict(ring="work", server="fig", on=True)])
        tang = next(r for r in ui.ways_to_unlock(machines, m) if r["title"] == "Tang")
        self.assertEqual(tang["sub"], "lime: off")
        details = {r["title"]: r["sub"] for r in tang["expand"]}
        self.assertEqual(details["Required responses"], "No Boot SSH fallback then")
        self.assertEqual(details["Reboot on Tang loss"], "Restarts locked when Tang is gone")

    def test_boot_ssh_warning_depends_on_tang_fallback(self):
        machine = dict(name="lime", over_ssh=True)
        for tang, n, words in [(False, 1, "waits for it at its screen"), (True, 2, "no longer be sent over the network")]:
            with self.subTest(tang=tang, n=n):
                switch = ui.boot_ssh_controls(machine, tang, n)["switch"]
                self.assertIn(words, switch["ask"][1])

    def test_boot_ssh_network_summary_matches_selection(self):
        machine = dict(name="lime", target="ucore", ssh_nets=[["10.8.0.0/16", "VPN"]])
        for picked, sub in [([], "From any address"), (["10.8.0.0/16"], "Only from those on")]:
            with self.subTest(picked=picked):
                rows = ui.boot_ssh_controls(dict(machine, ssh_from=picked), False, 1)["expand"]
                self.assertEqual(rows[0]["sub"], sub)

    def test_waiting_takes_priority_over_internet_delivery(self):
        machine = dict(name="fig", way="by a person", refill="lime", by_control=True, internet=True, over_ssh=True)
        for waiting, words in [([], "lime sends it over the Internet"), (["fig"], "It waits now")]:
            with self.subTest(waiting=waiting):
                rows = ui.ways_to_unlock([machine], machine, waiting)
                ssh = next(r for r in rows if r["title"] == "Boot SSH")
                self.assertIn(words, ssh["sub"])
                self.assertIn("host key on record", ssh["info"])

    def test_pending_settings_and_active_self_unlock_are_both_visible(self):
        m = dict(name="fig", way="by a person", chip="Boot SSH", line="By you", self_unlock={"until": 1800000000})
        parts = ui.nbde([m], None, pending=["fig"])["parts"]
        row, = parts[1]["rows"]
        self.assertIn(("Not applied", "warn"), row["pills"])
        self.assertIn("Self-unlock until", row.get("tag", ""))

    def test_first_password_takes_effect_only_on_apply(self):
        form = ui.luks_new_place({"name": "fig", "new": True})["parts"][0]
        self.assertIn("first apply", form["info"])
        self.assertIn("one-time password", form["info"])

    def test_login_after_restart_depends_on_store_opener(self):
        for auto, title, words in [(None, "Log in here once", "opens the secret store again"),
                                   ({"server": "lime"}, "Nothing to do", "Tang server on lime"),
                                   ({"disk": True, "server": "lime"}, "Nothing to do", "secret store opens at boot")]:
            with self.subTest(auto=auto):
                parts = ui.help_place(auto=auto)["parts"]
                rows = next(g["rows"] for g in parts if g.get("title") == "How to")
                back, = next(r["expand"] for r in rows if r["title"] == "Login after restart")
                self.assertEqual(back["title"], title)
                self.assertIn(words, back["sub"])


class TestControlReports(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(util.network_zone, None)
        root = Path(folder.name)
        self.c = control.Control(str(root / "fleet.yaml"), run_dir=str(root / "run"), clock=lambda: 100000)

    def test_encrypted_disk_alone_is_not_a_store_opener(self):
        with mock.patch.object(self.c, "_disk_encrypted", return_value=True):
            self.assertIsNone(self.c.auto_state())

    def test_store_metadata_without_binding_is_not_a_store_opener(self):
        Path(self.c.auto_file + ".json").write_text('{"ring":"home","server":"lime"}')
        self.assertIsNone(self.c.auto_state())

    def test_address_lookup_failure_reaches_the_page(self):
        failure = subprocess.CompletedProcess([], 1, "", "no master answered")
        with mock.patch.object(self.c, "locked", return_value=False), mock.patch.object(subprocess, "run", return_value=failure):
            got = self.c.new_addresses("fig")
        part, = ui.new_address_place("fig", got)["parts"]
        self.assertEqual(part["kind"], "banner")
        self.assertIn("no master answered", part["title"])

    def test_an_old_boot_is_not_a_new_audit_event(self):
        with mock.patch.object(self.c, "audit") as audit:
            self.c._opening_logged("fig", dict(at=1000, by=[], how="console"), dict(at=940, took=60))
            audit.assert_not_called()

    def test_full_log_warning_even_when_unlock_was_already_reported(self):
        self.c._unlock_told["fig"] = (99980, "alex")
        got = dict(at=99980, by=["alex"], how="password", full=True)
        with mock.patch.object(self.c, "audit") as audit:
            self.c._opening_logged("fig", got, dict(at=99940, took=60))
            audit.assert_called_once()
            self.assertTrue(audit.call_args.kwargs["full"])


class TestRelayReport(unittest.TestCase):
    def heard(self, line):
        host = SimpleNamespace(name="fig", fleet=None)
        master = SimpleNamespace(name="plum")
        # Master's clock reads 500 at local time 1000. Local disconnect was at 990.
        replies = {"plum": ("now 500\n" + line + "\n", 1000)}
        with mock.patch.object(bootrelay, "carriers", return_value=[master]), \
                mock.patch.object(bootrelay, "_ask_all", return_value=replies):
            return bootrelay.heard_since(host, 990)[0]

    def test_only_a_later_vpn_report_from_this_machine_proves_startup(self):
        self.assertEqual(self.heard("seen lime 192.0.2.7 491"), "")
        self.assertEqual(self.heard("seen fig 192.0.2.7 490"), "")
        self.assertEqual(self.heard("seen fig 192.0.2.7 491"), "runs")

    def test_only_a_later_dial_counts_as_still_waiting(self):
        self.assertEqual(self.heard("knock fig 192.0.2.7 480 490"), "")
        self.assertEqual(self.heard("knock fig 192.0.2.7 480 491"), "dials")

    def test_site_peer_at_same_address_is_named_in_both_descriptions(self):
        request = dict(machine="fig", address="192.0.2.4", was=[], near="", site=[], here=True, beside=[], let=[],
                       others=[], more=0, copied=False, changes=False, wait=None, first=900, last=990, masters=["lime"])
        self.assertIn("Another machine of its site is on the VPN from the same place.", bootrelay.dial_words(request))
        part = ui.new_address_place("fig", {"asks": [request]}, now=1000)["parts"][0]
        self.assertIn("On the VPN from here", [r["title"] for r in part["rows"]])
