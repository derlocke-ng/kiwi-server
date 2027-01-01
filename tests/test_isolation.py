"""What another test in the same process finds after the first one's cleanups."""
import contextlib
import importlib
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import test_kiwiserver as tk
from kiwiserver import control, remote, util, wgplain


@contextlib.contextmanager
def fixture(cls):
    if getattr(cls, "__unittest_skip__", False):
        raise unittest.SkipTest(cls.__unittest_skip_why__)
    case = cls()
    try:
        case.setUp()
        try:
            yield case
        finally:
            case.tearDown()
    finally:
        case.doCleanups()


class TestIsolation(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(sys, "path", sys.path[:]))

    def test_importing_tests_does_not_choose_a_checkout(self):
        names = "baseline golden invite_mark windows_restart_asks app_changes names sites_reported windows_after_rings windows_by_role firmware kiwiserver ai_model place_names"
        script = "import os, " + ", ".join("test_" + name for name in names.split()) + "\nprint(os.environ.get('KIWI_SERVER_HOME'))"
        env = dict(os.environ)
        env.pop("KIWI_SERVER_HOME", None)
        self.assertEqual(subprocess.check_output([sys.executable, "-c", script], cwd=tk.HERE, text=True, env=env).strip(), "None")

    def test_the_next_network_has_its_own_time_and_ssh_keys(self):
        with mock.patch.dict(util._network), mock.patch.multiple(remote, KNOWN_HOSTS="before", IDENTITIES=["mine"], CERTIFICATES=["cert"]):
            before = util._network["path"]
            with fixture(tk.Base) as case:
                util.network_zone(os.path.join(case.tmp, "fleet.yaml"))
                remote.configure(os.path.join(case.tmp, "known_hosts"))
            self.assertEqual((util._network["path"], remote.KNOWN_HOSTS, remote.IDENTITIES, remote.CERTIFICATES),
                             (before, "before", ["mine"], ["cert"]))

    def test_a_second_setup_leaves_neither_folder(self):
        with self.folders(), fixture(tk.Base) as case:
            case.setUp()

    def test_the_golden_key_ends_with_the_baseline(self):
        import test_baseline

        class Render(test_baseline.TestWhatIsOpen):
            pass

        key = wgplain.new_key
        try:
            Render.setUpClass()
            Render.tearDownClass()
        finally:
            Render.doClassCleanups()
        self.assertIs(wgplain.new_key, key)

    def test_the_control_nodes_work_ends_before_its_folder_goes(self):
        done = []
        with fixture(tk.Base) as case:
            node = control.Control(os.path.join(case.tmp, "fleet.yaml"), run_dir=os.path.join(case.tmp, "ram"))
            node.locked = lambda: False
            go = threading.Event()
            case.addCleanup(go.set)
            node.refresh_status = lambda: (go.wait(), done.append(os.path.isdir(case.tmp)))
            node.look()
            before = set(threading.enumerate())
            node.recovery_shown("key", "session")
            timers = [t for t in threading.enumerate() if t not in before and isinstance(t, threading.Timer)]
            for t in timers:
                self.addCleanup(t.cancel)
            self.assertTrue(timers)
        self.assertEqual(done, [True])
        self.assertEqual([t for t in timers if t.is_alive()], [])

    def test_the_other_tang_host_stops_listening(self):
        import test_tang_keys
        before = set(threading.enumerate())
        with fixture(test_tang_keys.TestTheScriptOnTheMachine) as case:
            case.serve("answer")
            new = set(threading.enumerate()) - before
        self.assertTrue(new)
        self.assertFalse(any(t.is_alive() for t in new))

    def test_an_existing_setting_survives(self):
        import test_lease, test_runbook
        with self.subTest("controller"), mock.patch.dict(os.environ, KIWI_CONTROLLER_LANS="before"), mock.patch.object(tk.WebBase, "setUp"):
            with fixture(tk.TestControllerLan):
                self.assertEqual(os.environ["KIWI_CONTROLLER_LANS"], "127.0.0.0/8")
            self.assertEqual(os.environ.get("KIWI_CONTROLLER_LANS"), "before")
        with mock.patch.dict(os.environ, KIWI_LOOK="before", KIWI_LEASE_BOOT="boot", KIWI_SSH_REUSE="1"):
            with fixture(test_runbook.TestAnOsUpdateThatFailed):
                self.assertEqual(os.environ["KIWI_LOOK"], "0")
            self.assertEqual(os.environ.get("KIWI_LOOK"), "before")
            with fixture(test_lease.TestLease) as case:
                case.test_a_boot_forgets_the_permissions_before_it()
            self.assertEqual(os.environ.get("KIWI_LEASE_BOOT"), "boot")
            with self.folders(), fixture(test_runbook.TestSshReuse) as case:
                case.test_plain_calls_share_a_connection_probes_and_forwards_do_not()
            self.assertEqual(os.environ.get("KIWI_SSH_REUSE"), "1")

    def test_a_page_that_could_not_start_leaves_the_settings_alone(self):
        import test_ui, test_place_names
        cleaned = []

        def broken(case):
            case.addCleanup(cleaned.append, os.environ["KIWI_UI"])
            raise OSError("no port")
        for cls, method in ((test_ui.SharedPageTest, "test_the_page_draws_the_shared_places"),
                            (test_place_names.ThePage, "test_the_addresses_stay_and_an_old_sections_address_opens_it")):
            with self.subTest(cls), mock.patch.dict(os.environ, KIWI_UI="classic"), mock.patch.object(tk.TestWeb, "setUp", broken):
                with self.assertRaisesRegex(OSError, "no port"), fixture(cls) as case:
                    getattr(case, method)()
                self.assertEqual(os.environ.get("KIWI_UI"), "classic")
                self.assertEqual(cleaned.pop(), "shared")

    def test_the_control_node_leaves_the_runtime_folder_alone(self):
        import test_names, test_unlock_tunnel
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, XDG_RUNTIME_DIR=d):
            with fixture(test_names.TestNames) as case:
                case.test_connect_to_vpn_never_installs()
            self.assertEqual(os.listdir(d), [])
            before = set(threading.enumerate())
            with fixture(test_unlock_tunnel.TestAllowOnce) as case:
                case.test_the_masters_are_asked_side_by_side()
                asked = set(threading.enumerate()) - before
            self.assertTrue(asked)
            self.assertFalse(any(t.is_alive() for t in asked))
            self.assertEqual(os.listdir(d), [])

    @unittest.skipUnless(tk._have_web(), "fastapi or uvicorn not installed")
    def test_the_page_waits_for_its_workers(self):
        import urllib.request
        import fastapi
        app, workers = fastapi.FastAPI(), []

        @app.get("/")
        def answer():
            workers.append(threading.current_thread())
            return True

        with fixture(unittest.TestCase) as case:
            _server, port = tk.serve_app(case, app, log_level="error")
            with urllib.request.urlopen("http://127.0.0.1:%d/" % port) as reply:
                self.assertEqual(reply.read(), b"true")
        self.assertEqual(len(workers), 1)
        self.assertFalse(workers[0].is_alive())

    def test_another_tests_patch_stays_in_place(self):
        import test_link_ca, test_renew, test_rotate_ca_vpn
        with tempfile.TemporaryDirectory() as d, mock.patch.object(test_link_ca.TestLinkedCa, "base", d, create=True):
            for cls in (test_link_ca.TestLinkedCa, test_rotate_ca_vpn.TestTheControlNodeTakesTheSteps, test_renew.TestInItsWindow):
                with self.subTest(cls):
                    patch = mock.patch.object(self, "patched", True, create=True)
                    patch.start()
                    self.addCleanup(patch.stop)
                    with fixture(cls) as case:
                        if cls is test_renew.TestInItsWindow:
                            case.test_the_job_hears_when_the_window_ends()
                    self.assertTrue(getattr(self, "patched", False))
                    patch.stop()

    def test_the_next_network_keeps_its_own_answers(self):
        import test_bootopen, test_flatpak, test_lancache, test_media_from_node, test_tang_keys
        from kiwiserver import health, iso, store, tangkeys, unlock
        for cls, method, answers in ((tk.TestModulePages, "test_a_module_names_its_pages_on_the_start_and_status_pages", health.PAGES),
                                     (tk.TestUnlock, "fake_remote", unlock._RING_FACTS), (tk.TestStoreKinds, "old_age", store._IMAGE_AGE),
                                     (test_tang_keys.TestWhoMay, "test_only_complete_requested_key_records_are_saved", tangkeys._HEARD),
                                     (test_flatpak.Sandbox, None, util._HOST_FOUND)):
            with self.subTest(cls), mock.patch.dict(answers, {"before": True}):
                with fixture(cls) as case:
                    if method == "old_age":
                        case.enterContext(case.old_age())
                    elif method:
                        getattr(case, method)()
                self.assertIn("before", answers)
        with mock.patch.object(iso, "LAN_CACHE", {"name": "before"}):
            with fixture(test_lancache.TestLanCache):
                self.assertNotEqual(iso.LAN_CACHE, {"name": "before"})
            self.assertEqual(iso.LAN_CACHE, {"name": "before"})
        with mock.patch.object(test_media_from_node.Node, "asked", ["before"]):
            with fixture(test_media_from_node.TestFetch):
                self.assertEqual(test_media_from_node.Node.asked, [])
            self.assertEqual(test_media_from_node.Node.asked, ["before"])
        with mock.patch.dict(util._network, path="before"):
            with fixture(test_bootopen.TestWhoItWas) as case:
                case.test_words()
            self.assertEqual(util._network["path"], "before")

    @contextlib.contextmanager
    def folders(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(tempfile, "tempdir", d):
            yield
            self.assertEqual(os.listdir(d), [])

    def test_the_test_machines_take_their_files_with_them(self):
        for name in ("client_disk.TestClientDisk", "client_vpn_swap.TestSwap", "clients.TestClientAgent", "clients.TestClientProfileAndOrders",
                     "auto_connect.Harness", "fleetstate.Base", "master_updates.Base", "master_updates.TestTheGuard", "media_from_node.TestFetch",
                     "media_key.TestAgentFirstKey", "opens.TestOpens", "opens.TestLowMemory", "orders.TestAgentOrders", "partstandby.TestStandby",
                     "signup.TestSignup", "signup.TestJabberSignup", "disk_encryption_switch.TestSwitch.fleet", "first_admin.FirstAdminTest.control",
                     "careful.TestCareful.test_the_script_counts_a_login_or_a_redirect_as_an_answer", "clientiso.TestClientIso.test_an_iso_is_remastered_with_the_kickstart",
                     "masters_in_turn.TestAMasterIsBack.test_its_report_at_the_control_node", "offsite_network.TestOffsiteSftp.test_the_confirmed_key_stays_with_the_restored_network",
                     "unitsh.TestUnitSh.test_a_unit_is_written_reloaded_and_enabled_only_when_needed", "coreos_unlock.TestWhileItUpdates.test_it_waits_for_the_update",
                     "fleetstate.TestTrade.test_the_control_nodes_state_becomes_this_copys", "kiwiserver.TestLocalAI.test_opencode_gets_the_context_the_patience_and_the_top_k",
                     "kiwiserver.TestAppDoc.test_a_change_in_the_app_keeps_the_empty_blocks_that_mean_something",
                     "kiwiserver.TestLockedStoreWrites.test_no_secrets_folder_on_disk_while_the_store_is_locked",
                     "kiwiserver.TestNetcupDropped.test_a_dropped_connection_is_said_not_a_traceback",
                     "remote_hang.TestRemoteHang.test_without_a_timeout_nothing_changes", "kiwiserver.TestRemote.test_target_run_and_put",
                     "wipe.OnMachine.test_what_ssh_makes_of_a_strict_connection"):
            with self.subTest(name):
                module, cls, *make = name.split(".")
                with self.folders(), fixture(getattr(importlib.import_module("test_" + module), cls)) as case:
                    if make:
                        getattr(case, make[0])()


class TestServerLocks(unittest.TestCase):
    HOLD = ("import sys\nsys.path[:0] = sys.argv[2:]\nimport kiwi_test\nkiwi_test.own_server_locks(sys.argv[1])\nfrom kiwiserver import cli\n"
            "with cli._local_install({'id': 7}, 'gate', sys.argv.pop()):\n    print('held', flush=True)\n    sys.stdin.read()\n")

    def hold(self, shard, provider):
        here = os.path.dirname(os.path.abspath(__file__))
        p = subprocess.Popen([sys.executable, "-c", self.HOLD, shard, here, os.path.join(os.path.dirname(here), "lib"), provider], text=True,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(p.communicate)
        return p

    def test_two_shards_install_the_same_made_up_server(self):
        """run-parallel.py's processes each have a made-up server 7; two processes of one test still meet at its lock."""
        for provider in ("netcup", "hetzner"):
            with self.subTest(provider):
                name = "isolation-%d" % os.getpid()
                self.assertEqual(self.hold(name + "a", provider).stdout.readline(), "held\n")
                self.assertEqual(self.hold(name + "b", provider).stdout.readline(), "held\n")
                self.assertIn("already installing %s server 7" % provider, self.hold(name + "a", provider).communicate()[1])
