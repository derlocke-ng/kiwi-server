"""What a network backup lacks is said, and a restore that was cut off goes on (the outside review of 20 Dec 2026, C2)."""
import io
import json
import os
import threading
import time
import unittest
from unittest import mock

from kiwiserver import backup, cli, config, control, copylogin, recovery, util
from kiwiserver.util import KiwiError
from test_kiwiserver import Base, StoreBase, have, web_module

AGE = have("age") and have("age-keygen")


class SlowOutput(io.StringIO):
    def write(self, text):
        n = super().write(text)
        time.sleep(0.005)       # Let another thread run before print writes its newline.
        return n


class TestBackupMachines(Base):
    run_cli = StoreBase.run_cli

    def setUp(self):
        super().setUp()
        names = "jade lime plum fig pear date kiwi apple cherry mango".split()
        self.f = self.fleet({"defaults": self.base_defaults(backup={"hosts": names, "keep": 3}),
                             "hosts": {n: {} for n in names}})
        self.enterContext(mock.patch.dict(os.environ, KIWI_AT_ONCE=""))
        self.enterContext(mock.patch.object(backup, "has_store", return_value=True))
        self.enterContext(mock.patch.object(backup, "create_copy", return_value=b"encrypted"))
        self.enterContext(mock.patch.object(backup, "ssh_target", lambda h, override=None: override or h.name))
        self.wrap = self.enterContext(mock.patch.object(backup, "for_offsite", return_value=b"wrapped"))
        self.boot = self.enterContext(mock.patch.object(backup, "store_boot", side_effect=lambda data, tgt, name: ("kept", name)))
        copylogin.note(self.f.resolve_path("secrets"), recovery="test login key")
        self.install = self.enterContext(mock.patch.object(copylogin, "install"))

    def test_only_the_machine_that_names_the_archive_gets_credit(self):
        answers = {"jade": b"", "lime": b"fleet-new.tar.old\n", "fig": b"other\nfleet-new.tar\n"}
        with mock.patch.object(backup, "archive_name", return_value="fleet-new.tar"), \
                mock.patch.object(backup, "_ssh", lambda tgt, *args: answers[tgt]):
            rc, out, err = self.run_cli("backup", self.f.path, *answers)
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(err.count("The machine did not confirm the copy."), 2)
        self.assertIn("did not reach jade, lime", err)
        self.assertEqual(out.count(" stored in "), 1)
        state = cli.fleet_state(self.f)
        for places in (state["copy"]["hosts"], state["copy"]["boot"], state[copylogin.STATE]):
            self.assertEqual(list(places), ["fig"])

    def test_an_empty_answer_does_not_delay_the_daily_backup(self):
        with mock.patch.object(backup, "_ssh", return_value=b""):
            result = self.run_cli("backup", self.f.path, "jade")
        c = control.Control(self.f.path, run_dir=os.path.join(self.tmp, "ram"))
        with mock.patch.object(c, "locked", return_value=False), mock.patch.object(copylogin, "read", return_value={}), \
                mock.patch.object(c, "start", return_value="job"), mock.patch.dict(os.environ, KIWI_NO_DAILY_COPY=""):
            self.assertEqual(c.copy_tick(now=time.time() + 7 * 3600), "job")
        self.assertEqual(result, (1, "", "error: The machine did not confirm the copy.\n"))

    def test_the_offsite_inventory_must_name_the_archive_on_its_own_line(self):
        name = backup.offsite_name(0)
        for reply in ("", name + ".old", "other " + name):
            with self.subTest(reply=reply), mock.patch.object(backup, "_ssh", return_value=reply.encode()), \
                    self.assertRaisesRegex(KiwiError, "The machine did not confirm the copy"):
                backup.store_offsite(b"wrapped", "fig", name)

    def test_a_different_boot_archive_does_not_confirm_this_copy(self):
        self.boot.side_effect = [("kept", backup.offsite_name(0)), ("writable", backup.offsite_name(0))]
        with mock.patch.object(backup, "store_remote", side_effect=lambda data, tgt, name, keep: [name]):
            rc, out, err = self.run_cli("backup", self.f.path, "jade", "fig")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("boot partition", out)
        self.assertEqual(err.count("The machine did not confirm the copy."), 2)
        self.assertIn("stays writable", err)
        self.assertNotIn("boot", cli.fleet_state(self.f)["copy"])

    def test_a_closed_pipe_does_not_decide_whether_the_backup_arrived(self):
        fleet = self.fleet({"defaults": self.base_defaults(), "hosts": {"jade": {}, "fig": {}}})
        cli.record_applied(fleet, "jade", "fig")
        for buffering, missing in ((1, "jade"), (1, None), (-1, "fig")):
            sent = []

            def send(data, tgt, name, keep):
                sent.append(tgt)
                if tgt == missing:
                    raise KiwiError("No answer.")
                return [name]

            reader, writer = os.pipe()
            os.close(reader)
            self.boot.reset_mock()
            with self.subTest(buffering=buffering, missing=missing), os.fdopen(writer, "w", buffering) as pipe, \
                    mock.patch("sys.stdout", pipe), mock.patch("sys.stderr", io.StringIO()) as err, \
                    mock.patch.object(backup, "store_remote", send), mock.patch.object(cli, "offsite_copies", return_value=[]) as offsite:
                rc = cli.main(["backup", fleet.path])
                self.assertCountEqual(sent, fleet.hosts)
                self.assertEqual(rc, 1 if missing else 0, err.getvalue())
                self.assertCountEqual([c.args[1] for c in self.boot.call_args_list], set(fleet.hosts) - {missing})
                offsite.assert_called_once()

    def test_only_a_broken_progress_pipe_can_be_ignored(self):
        self.offsite_servers([self.f.hosts["fig"]])
        with mock.patch.object(cli, "load", return_value=(self.f, None, None)), mock.patch.object(util, "say", side_effect=BrokenPipeError), \
                mock.patch.object(backup, "store_offsite", side_effect=lambda data, tgt, name: [name]) as offsite, \
                mock.patch.object(backup, "store_remote", side_effect=lambda data, tgt, name, keep: [name]):
            rc, out, err = self.run_cli("backup", self.f.path, "jade", "--local", self.tmp, "--passphrase-file", "unused")
        self.assertEqual(rc, 0, out + err)
        offsite.assert_called_once()
        state = cli.fleet_state(self.f)["copy"]
        self.assertIn("local", state)
        self.assertIn("jade", state["boot"])
        with mock.patch.object(backup, "create_copy", side_effect=BrokenPipeError):
            self.assertEqual(self.run_cli("backup", self.f.path, "jade")[0], 1)

    def test_ten_transfers_go_up_to_eight_at_once(self):
        active = peak = 0
        lock = threading.Lock()

        def send(data, tgt, name, keep):
            nonlocal active, peak
            self.assertEqual((data, keep), (b"encrypted", 3))
            with lock:
                active += 1
                peak = max(active, peak)
            time.sleep(0.3)
            with lock:
                active -= 1
            return [name]

        with mock.patch.object(backup, "store_remote", send):
            rc, out, err = self.run_cli("backup", self.f.path)
        self.assertEqual(rc, 0, out + err)
        self.assertGreater(peak, 2)         # (counted, no time: a busy computer starts them one by one)
        self.assertLessEqual(peak, 8)
        self.assertCountEqual(cli.fleet_state(self.f)["copy"]["hosts"], self.f.hosts)

    def test_simultaneous_transfers_leave_whole_records(self):
        together = threading.Barrier(8, timeout=3)
        first = list(self.f.hosts)[:8]
        steps = []
        record = recovery.record_copy

        def send(data, tgt, name, keep):
            if tgt in first:
                together.wait()
            return [name]

        def note(fleet, hosts, data):
            steps.append((hosts[0], "record"))
            time.sleep(0.01)
            record(fleet, hosts, data=data)

        def boot(data, tgt, name):
            steps.append((tgt, "boot"))
            time.sleep(0.01)
            return "kept", name

        self.install.side_effect = lambda h, *a, **kw: steps.append((h.name, "login"))
        self.boot.side_effect = boot
        with mock.patch.object(backup, "store_remote", send), mock.patch.object(recovery, "record_copy", note):
            rc, out, err = self.run_cli("backup", self.f.path)
        self.assertEqual(rc, 0, out + err)
        state = cli.fleet_state(self.f)
        for places in (state["copy"]["hosts"], state["copy"]["boot"], state[copylogin.STATE]):
            self.assertCountEqual(places, self.f.hosts)
        self.wrap.assert_called_once()
        for i in range(0, len(steps), 3):
            self.assertEqual(steps[i:i + 3], [(steps[i][0], step) for step in ("record", "login", "boot")])

    def test_only_successes_are_noted_and_failures_follow_the_file(self):
        failed = ["jade", "fig", "apple"]
        stored = []

        def send(data, tgt, name, keep):
            if tgt in failed:
                raise KiwiError("No answer.")
            stored.append(tgt)
            return [name]

        with mock.patch.object(backup, "store_remote", send):
            rc, out, err = self.run_cli("backup", self.f.path, *reversed(self.f.hosts))
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(err.splitlines()[-1], "error: the network backup did not reach jade, fig, apple")
        self.assertCountEqual(err.splitlines()[:-1], ["warning: %s: not stored: No answer." % n for n in failed])
        reached = set(self.f.hosts) - set(failed)
        self.assertCountEqual(stored, reached)
        state = cli.fleet_state(self.f)
        for places in (state["copy"]["hosts"], state["copy"]["boot"], state[copylogin.STATE]):
            self.assertCountEqual(places, reached)

    def test_no_room_for_another_program_is_that_machines_failure_alone(self):
        """An OSError (too many open files) ended the whole command, and the offsite copy was left out (outside review, 1 Jan 2027)."""
        def send(data, tgt, name, keep):
            if tgt == "fig":
                raise OSError(24, "Too many open files")
            return [name]
        with mock.patch.object(backup, "store_remote", send), mock.patch.object(cli, "offsite_copies", return_value=[]) as offsite:
            rc, out, err = self.run_cli("backup", self.f.path)
            self.assertEqual(rc, 1, out + err)
            offsite.assert_called_once()
            self.assertEqual(self.run_cli("backup", self.f.path, "fig")[0], 1)
        self.assertEqual(err.splitlines()[-1], "error: the network backup did not reach fig")
        self.assertCountEqual(cli.fleet_state(self.f)["copy"]["hosts"], set(self.f.hosts) - {"fig"})

    def test_every_machine_gets_its_turn_with_one_thread_and_when_the_note_of_one_fails(self):
        stored = []
        with mock.patch.object(backup, "store_remote", lambda data, tgt, name, keep: stored.append(tgt) or [name]), \
                mock.patch.object(cli.threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            rc, out, err = self.run_cli("backup", self.f.path)
        self.assertEqual((rc, stored), (0, list(self.f.hosts)), out + err)
        stored.clear()
        real = recovery.record_copy

        def note(fleet, hosts=(), **more):
            if hosts == ["lime"]:
                raise OSError(24, "Too many open files")
            return real(fleet, hosts, **more)
        with mock.patch.object(backup, "store_remote", lambda data, tgt, name, keep: stored.append(tgt) or [name]), \
                mock.patch.object(recovery, "record_copy", note):
            rc, out, err = self.run_cli("backup", self.f.path)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("lime: the copy is stored there, and could not be noted: [Errno 24] Too many open files", err)
        self.assertCountEqual(stored, self.f.hosts)
        self.assertCountEqual(cli.fleet_state(self.f)["copy"]["hosts"], self.f.hosts)     # (lime's note is from the first run)

    def offsite_servers(self, servers):
        for h in servers:
            h.role_settings_raw = h.module_settings = {"backup-server": {"offsite_url": "https://example.org"}}
            h.modules = ["backup-server"]
        cli.record_applied(self.f, *(h.name for h in servers))
        self.enterContext(mock.patch.object(cli.rolesmod, "resolve_settings"))

    def test_one_unreachable_machine_still_allows_independent_offsite_copies(self):
        self.offsite_servers([self.f.hosts["fig"], self.f.hosts["lime"]])
        failure = util.NamedError("no-answer", "No answer.")
        with mock.patch.dict(os.environ, KIWI_NAMES="1"), mock.patch.object(cli, "load", return_value=(self.f, None, None)), \
                mock.patch.object(backup, "store_remote", side_effect=failure), mock.patch.object(backup, "_ssh") as offsite, \
                mock.patch.object(backup, "offsite_name", return_value=backup.offsite_name(0)):
            self.assertEqual(self.run_cli("backup", self.f.path, "jade", "--ssh", "core@192.0.2.5"),
                             (1, "", "error: No answer.\nkiwi-error: no-answer\n"))
            offsite.assert_not_called()
            offsite.side_effect = lambda tgt, *args: b"19700101T000000Z.age\n" if tgt == "fig" else b""
            rc, out, err = self.run_cli("backup", self.f.path, "jade")
            self.wrap.side_effect = KiwiError("Offsite preparation failed.")
            again = self.run_cli("backup", self.f.path, "jade")
        self.assertCountEqual([c.args[0] for c in offsite.call_args_list], ["fig", "lime"])
        self.assertIn("fig: the network backup goes to its offsite copy", out)
        self.assertIn("lime: not stored for its offsite copy: The machine did not confirm the copy.", err)
        self.assertEqual(rc, 1)
        self.assertTrue(err.endswith("error: No answer.\nkiwi-error: no-answer\n"), err)
        self.assertEqual(again, (1, "", "warning: the offsite copies could not be prepared: Offsite preparation failed.\nerror: No answer.\nkiwi-error: no-answer\n"))

    def test_one_machine_keeps_its_error_and_ssh_override(self):
        target = "core@192.0.2.5"
        caller = threading.current_thread()

        def fail(data, tgt, name, keep):
            self.assertIs(threading.current_thread(), caller)
            raise util.NamedError("no-answer", "No answer.")

        with mock.patch.dict(os.environ, KIWI_NAMES="1"), mock.patch.object(backup, "store_remote", fail):
            for args in ([], ["--ssh", target]):
                self.assertEqual(self.run_cli("backup", self.f.path, "jade", *args),
                                 (1, "", "error: No answer.\nkiwi-error: no-answer\n"))
        self.assertNotIn("copy", cli.fleet_state(self.f))
        self.install.assert_not_called()
        self.boot.assert_not_called()
        with mock.patch.object(backup, "store_remote", return_value=["copy"]) as send:
            rc, out, err = self.run_cli("backup", self.f.path, "jade", "--ssh", target)
            self.assertEqual(rc, 0, out + err)
            self.assertEqual(self.run_cli("backup", self.f.path, "jade", "fig", "--ssh", target),
                             (1, "", "error: --ssh goes with exactly one machine\n"))
        for step in (send, self.install, self.boot):
            step.assert_called_once()
            self.assertEqual(step.call_args.args[1], target)

    def test_a_failed_login_leaves_the_copy_and_boot_copy_in_place(self):
        with mock.patch.object(backup, "store_remote", side_effect=lambda data, tgt, name, keep: [name]):
            for error in (KiwiError("Login failed."), OSError("Login failed.")):
                with self.subTest(error=error):
                    self.install.side_effect = error
                    self.boot.reset_mock()
                    rc, out, err = self.run_cli("backup", self.f.path, "jade")
                    self.assertEqual(rc, 0, out + err)
                    self.assertEqual(err, "warning: jade: a new machine cannot fetch the network backup from it yet: Login failed.\n")
                    self.assertIn(" stored in ", out)
                    self.boot.assert_called_once()
                    state = cli.fleet_state(self.f)
                    self.assertIn("jade", state["copy"]["hosts"])
                    self.assertIn("jade", state["copy"]["boot"])
                    self.assertNotIn("jade", state.get(copylogin.STATE, {}))

    def test_a_render_keeps_its_login_warning(self):
        self.f.defaults["backup"]["hosts"] = ["jade"]
        self.install.side_effect = KiwiError("Login failed.")
        with mock.patch.object(backup, "store_remote", side_effect=lambda data, tgt, name, keep: [name]), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()) as err:
            cli.auto_backup(self.f)
        self.assertEqual(err.getvalue(), "warning: jade: a new machine cannot fetch the network backup from it yet: Login failed.\n")
        self.boot.assert_called_once()

    def test_each_machine_speaks_in_whole_lines(self):
        together = threading.Barrier(8, timeout=3)
        names = list(self.f.hosts)[:8]

        def send(data, tgt, name, keep):
            together.wait()
            if tgt in names[:3]:
                raise KiwiError("No answer.")
            return [name]

        def login(fleet, h, tgt):
            if h.name in ("fig", "pear"):
                raise KiwiError("Login failed.")

        log = SlowOutput()
        with mock.patch("sys.stdout", log), mock.patch("sys.stderr", log), mock.patch.object(backup, "store_remote", send), \
                mock.patch.object(cli, "copy_login", login), \
                mock.patch.object(backup, "archive_name", return_value="fleet.tar"), mock.patch.object(backup, "offsite_name", return_value="boot.age"):
            rc = cli.main(["backup", self.f.path, *names])
        self.assertEqual(rc, 1)
        lines = log.getvalue().splitlines()
        self.assertEqual(lines.pop(), "error: the network backup did not reach jade, lime, plum")
        for n in names[3:]:
            stored = ":: %s: fleet.tar stored in %s (1 kept)" % (n, backup.REMOTE_DIR)
            self.assertIn(stored, lines)
            i = lines.index(stored)
            del lines[i]
            if n in ("fig", "pear"):
                self.assertEqual(lines.pop(i), "warning: %s: a new machine cannot fetch the network backup from it yet: Login failed." % n)
            self.assertEqual(lines.pop(i), ":: %s: the network backup on its boot partition too (boot.age)" % n)
        self.assertCountEqual(lines, ["warning: %s: not stored: No answer." % n for n in names[:3]])

    def test_offsite_transfers_overlap_and_return_failures_in_file_order(self):
        servers = list(self.f.hosts.values())[:4]
        self.offsite_servers(servers)
        together = threading.Barrier(len(servers), timeout=3)

        def send(data, tgt, name):
            self.assertEqual(data, b"wrapped")
            together.wait()
            if tgt in ("jade", "plum"):
                raise KiwiError("No answer.")
            return [name]

        with mock.patch.object(backup, "store_offsite", send), mock.patch("sys.stdout", SlowOutput()) as log:
            failed = cli.offsite_copies(self.f, b"encrypted", 0)
        self.assertEqual([(h.name, str(e)) for h, e in failed], [("jade", "No answer."), ("plum", "No answer.")])
        line = ":: %s: the network backup goes to its offsite copy too (19700101T000000Z.age, 1 kept)"
        self.assertCountEqual(log.getvalue().splitlines(), [line % n for n in ("lime", "fig")])
        self.wrap.assert_called_once_with(self.f, b"encrypted")


@unittest.skipUnless(AGE, "age not installed")
class TestNetworkBackup(StoreBase):
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        with open(os.path.join(os.path.dirname(self.f.path), "notes.txt"), "w") as f:
            f.write("mine\n")

    def fleet_with(self, *extra):
        fleet = config.Fleet.load(self.f.path)
        fleet.defaults.setdefault("backup", {})["extra"] = list(extra)
        return fleet

    def test_an_unreadable_copy_has_no_date(self):
        data = backup.create_copy(self.fleet_with())
        self.assertIsNotNone(backup.made_at(data))
        self.assertIsNone(backup.made_at(data[:100]))

    def test_an_extra_never_takes_the_store_or_its_contents_twice(self):
        fleet = self.fleet_with("notes.txt", "secrets", "secrets.age", "secrets.recipients", "also.txt")
        os.symlink(fleet.resolve_path("secrets/seed"), fleet.resolve_path("also.txt"))
        self.assertEqual(sorted(name for _path, name in backup.copy_files(fleet)), ["fleet.yaml", "notes.txt"])

    def test_what_is_named_and_not_there_is_said_in_it_and_beside_it(self):
        fleet = self.fleet_with("notes.txt", "usb/keys.kdbx")
        self.assertEqual(backup.missing(fleet), ["usb/keys.kdbx"])
        data = backup.create_copy(fleet)
        manifest, files = backup.read_copy(data)
        self.assertEqual(manifest["without"], ["usb/keys.kdbx"])
        self.assertIn("notes.txt.age", files)
        self.assertEqual(backup.shortfalls(fleet, data), ["it is without usb/keys.kdbx: named in backup.extra, and not there"])
        state = {"copy": {"hosts": {}, "fetched": int(time.time())}}
        c = recovery.copy_check(fleet, state, [], "f", time.time())
        self.assertIs(c["ok"], False)
        self.assertIn("without usb/keys.kdbx", c["text"])
        whole = self.fleet_with("notes.txt")
        self.assertNotIn("without", backup.read_copy(backup.create_copy(whole))[0])
        self.assertIs(recovery.copy_check(whole, state, [], "f", time.time())["ok"], True)

    def test_a_network_backup_without_its_fleet_file_or_its_signing_key_is_none(self):
        """A network backup is read back before it counts, and a signing key that cannot be read is an error (a review, 25 Dec
        2026)."""
        fleet = self.fleet_with()
        real = backup._copy_files
        with mock.patch.object(backup, "_copy_files", lambda f: ([x for x in real(f)[0] if x[1] != "fleet.yaml"], real(f)[1])), \
                self.assertRaises(KiwiError):
            backup.create_copy(fleet)
        read = util.read_text

        def unreadable(path, *a, **kw):
            if path.endswith(backup.storemod.COPY_KEY):
                raise OSError(5, "Input/output error")
            return read(path, *a, **kw)
        with mock.patch.object(util, "read_text", unreadable), self.assertRaises(OSError):
            backup.create_copy(fleet)
        path = fleet.resolve_path("secrets/" + backup.storemod.COPY_KEY)
        for empty in ("", "  \n"):                 # there and empty: no unsigned one in its place
            with mock.patch.object(util, "read_text", lambda p, *a, **kw: empty if p == path else read(p, *a, **kw)), \
                    self.assertRaisesRegex(KiwiError, "signing key"):
                backup.create_copy(fleet)

    def test_a_network_backup_for_the_recovery_key_of_before_is_said(self):
        fleet = self.fleet_with()
        recovery.record_copy(fleet, local=os.path.join(self.tmp, "stick"))
        from kiwiserver import cli
        state = cli.fleet_state(fleet)
        self.assertIs(recovery.copy_check(fleet, state, [], "f", time.time())["ok"], True)
        st = backup.storemod.Store.for_fleet(fleet.path)
        secret, public = backup.storemod.keygen(st.pq())
        st.take_recovery(public, backup.storemod.copy_key_from(secret))
        c = recovery.copy_check(fleet, state, [], "f", time.time())
        self.assertIs(c["ok"], False)
        self.assertIn("old recovery key", c["text"])

    def rotated(self, fleet):
        st = backup.storemod.Store.for_fleet(fleet.path)
        secret, public = backup.storemod.keygen(st.pq())
        st.take_recovery(public, backup.storemod.copy_key_from(secret))

    def test_a_power_cut_between_the_list_and_the_copy_key_signs_nothing_and_says_so(self):
        """The new recovery key on the list, the store still with the copy key of the old one (the cut in _put_recovery before
        the store had it, finished at the next open): no network backup is signed with the old key's copy key, which the new
        recovery key would refuse as another network's; it is made unsigned and said."""
        fleet = self.fleet_with()
        sm = backup.storemod
        st = sm.Store.for_fleet(fleet.path)
        secret, public = sm.keygen(st.pq())
        st._set_ways([(n, k) for n, k in st.ways() if n != "recovery"] + [("recovery", public)], st.store_id())
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(fleet)
        self.assertIn("signing key is still the one of the recovery key before", warned.call_args[0][0])
        self.assertNotIn("signature", backup.read_copy(data)[0])
        with self.assertRaises(util.NamedError) as said:          # said as unsigned, not as another network's
            backup.open_copy(data, secret)
        self.assertEqual(said.exception.name, "unsigned-copy")
        rc, _out, err = self.run_cli("secrets", "copy-key", fleet.path, "--identity", self.key_file(secret))
        self.assertEqual(rc, 0, err)
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(fleet)
        warned.assert_not_called()
        backup.open_copy(data, secret)

    def key_file(self, secret):
        path = os.path.join(self.tmp, "recovery.txt")
        util.write_text(path, secret + "\n", 0o600)
        return path

    def test_the_copy_key_names_its_recovery_key_wherever_it_is_written(self):
        sm = backup.storemod
        st = sm.Store.for_fleet(self.f.path)

        def named():
            return util.read_text(os.path.join(st._tree(), sm.COPY_KEY_FOR)).strip()
        self.assertEqual(named(), sm.key_sum(sm.recovery_public(util.read_text(st.recipients))))     # (init)
        secret, public = sm.keygen(st.pq())
        with mock.patch.object(st, "_reencrypt", side_effect=KiwiError("age refused")), self.assertRaises(KiwiError):
            st.take_recovery(public, sm.copy_key_from(secret))
        self.assertNotEqual(named(), sm.key_sum(public))        # (not put in place: both files as they were)
        st.take_recovery(public, sm.copy_key_from(secret))
        self.assertEqual(named(), sm.key_sum(public))
        self.assertEqual(util.read_text(os.path.join(st._tree(), sm.COPY_KEY)).strip(), sm.copy_key_from(secret))
        self.assertFalse(sm.copy_key_names_another(None, util.read_text(st.recipients)))      # (none beside it: it signs)

    def test_a_copy_key_cut_off_at_any_write_signs_for_its_recovery_key_or_not_at_all(self):
        """Every write of the copy key and what it is for, cut off one by one: the network backup is signed with a copy key
        that the listed recovery key checks, or not signed and said; never for a key nobody restores with."""
        sm = backup.storemod
        st = sm.Store.for_fleet(self.f.path)
        secret, public = sm.keygen(st.pq())
        real, tree = sm.Store._write_copy_key, st._tree()
        kept = {n: util.read_bytes(os.path.join(tree, n)) for n in (sm.COPY_KEY, sm.COPY_KEY_FOR)}
        for listed, key in ((self.recovery, secret), (secret, secret)):     # (before take_recovery's list; copy-key's mending)
            if listed is secret:
                st._set_ways([(n, k) for n, k in st.ways() if n != "recovery"] + [("recovery", public)], st.store_id())
            for cut in (1, 2, 3):
                for n, data in kept.items():
                    util.write_bytes(os.path.join(tree, n), data, 0o600)
                calls = []

                def write(path, data):
                    calls.append(path)
                    if len(calls) == cut:
                        raise OSError("the power went")
                    return real(path, data)
                with mock.patch.object(sm.Store, "_write_copy_key", side_effect=write), self.assertRaises(OSError):
                    sm.Store._write_copy_keys(tree, sm.copy_key_from(key), public)
                with mock.patch.object(util, "warn") as warned:
                    manifest = backup.read_copy(backup.create_copy(self.fleet_with()))[0]
                if "signature" in manifest:
                    self.assertTrue(backup.signed_with(manifest, sm.copy_key_from(listed)), (listed is secret, cut))
                    warned.assert_not_called()
                else:
                    self.assertIn("no signature for the recovery key", warned.call_args[0][0])

    def test_a_failed_write_of_the_new_copy_key_leaves_the_old_one(self):
        sm = backup.storemod
        st = sm.Store.for_fleet(self.f.path)
        secret, public = sm.keygen(st.pq())
        real, failed = sm.Store._write_copy_key, []

        def full(path, data):           # (once: what puts the old one back has room again)
            if path.endswith(sm.COPY_KEY_FOR) and data.strip() and not failed:
                failed.append(path)
                raise OSError("No space left on device")
            return real(path, data)
        with mock.patch.object(sm.Store, "_write_copy_key", side_effect=full), self.assertRaises(OSError):
            st.take_recovery(public, sm.copy_key_from(secret))
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(self.fleet_with())
        warned.assert_not_called()
        backup.open_copy(data, self.recovery)

    def test_a_power_cut_in_a_new_recovery_key_of_a_store_from_before_signs_nothing(self):
        """A store from before copy-auth.for: a new recovery key on the list, its secrets.age not written yet when the power
        went. The next open does not sign on with the copy key of the recovery key of before."""
        import shutil
        sm = backup.storemod
        st = sm.Store.for_fleet(self.f.path)
        os.remove(os.path.join(st._tree(), sm.COPY_KEY_FOR))
        st.sync()
        secret, public = sm.keygen(st.pq())
        with mock.patch.object(st, "_set_ways", side_effect=SystemExit("the power went")), self.assertRaises(SystemExit):
            st.take_recovery(public, sm.copy_key_from(secret))      # (the list's own cut: as Store._set_ways_alone writes it)
        st._write_ways([(n, k) for n, k in st.ways() if n != "recovery"] + [("recovery", public)], st.store_id())
        util.write_text(st.changing, "", 0o600)
        ram = st.runtime()
        os.remove(st.link)
        shutil.rmtree(ram)                      # (RAM is gone, nothing was synced)
        st.unlock(sm.keyring_get(st.store_id()))
        with mock.patch.object(util, "warn") as warned:
            data = backup.create_copy(self.fleet_with())
        self.assertIn("no signature for the recovery key", warned.call_args[0][0])
        self.assertEqual(backup.check_signature(backup.read_copy(data)[0], secret, unsigned_ok=True), backup.UNSIGNED)

    def test_a_failed_init_leaves_no_copy_key_beside_the_plain_secrets(self):
        sm = backup.storemod
        other = os.path.join(self.tmp, "second")
        os.makedirs(os.path.join(other, "secrets"))
        util.write_text(os.path.join(other, "secrets", "seed"), "x")
        with mock.patch.object(sm.Store, "_encrypt", side_effect=KiwiError("age refused")), self.assertRaises(KiwiError):
            sm.Store(other).init()
        self.assertEqual(os.listdir(os.path.join(other, "secrets")), ["seed"])

    def check(self, fleet):
        from kiwiserver import cli
        return recovery.copy_check(fleet, cli.fleet_state(fleet), [], "f", time.time())

    def test_the_recovery_key_noted_is_the_one_of_the_backup_itself(self):
        """Made before the recovery key changed, stored after: it opens with the old one, and that is said."""
        fleet = self.fleet_with()
        data = backup.create_copy(fleet)
        self.rotated(fleet)
        recovery.record_copy(fleet, local=os.path.join(self.tmp, "stick"), data=data)
        c = self.check(fleet)
        self.assertIs(c["ok"], False)
        self.assertIn("old recovery key", c["text"])
        recovery.record_copy(fleet, local=os.path.join(self.tmp, "stick"), data=backup.create_copy(fleet))
        self.assertIs(self.check(fleet)["ok"], True)

    def test_each_place_keeps_the_recovery_key_of_its_own_backup(self):
        """The newest one, in a folder, is for the old key; one fetched a moment before is for the new: the newest counts."""
        fleet, now = self.fleet_with(), time.time()
        data = backup.create_copy(fleet)
        self.rotated(fleet)
        recovery.record_copy(fleet, fetched=True, now=now - 10)
        recovery.record_copy(fleet, local=os.path.join(self.tmp, "stick"), data=data, now=now)
        c = self.check(fleet)
        self.assertIs(c["ok"], False)
        self.assertIn("old recovery key", c["text"])

    def test_a_recovery_key_that_cannot_be_told_is_no_pass(self):
        fleet = self.fleet_with()
        with mock.patch.object(backup.storemod.Store, "ways", side_effect=OSError(5, "Input/output error")):
            recovery.record_copy(fleet, fetched=True)
        c = self.check(fleet)
        self.assertIs(c["ok"], False)
        self.assertIn("cannot be told", c["text"])
        recovery.record_copy(fleet, local=os.path.join(self.tmp, "stick"), data=backup.create_copy(fleet), now=time.time() + 5)
        self.assertIs(self.check(fleet)["ok"], True)
        with mock.patch.object(backup.storemod.Store, "ways", side_effect=OSError(5, "Input/output error")):
            self.assertIs(self.check(fleet)["ok"], False)

    def test_one_too_large_for_the_page_is_said(self):
        with self.subTest("control page"):
            self.assertEqual(backup.COPY_MOST, web_module().COPY_MAX)
        self.assertEqual(backup.COPY_MOST, copylogin.COPY_MAX)
        said = backup.shortfalls(self.fleet_with(), b"x" * (backup.COPY_MOST + 1))
        self.assertEqual(len(said), 1)
        self.assertIn("more than the 64 MB the control page takes", said[0])

    def test_a_secrets_folder_alone_means_another_network_is_there(self):
        data = backup.create_copy(self.fleet_with())
        into = os.path.join(self.tmp, "back")
        os.makedirs(os.path.join(into, "secrets"))
        with self.assertRaisesRegex(KiwiError, "holds a network already"):
            backup.restore_copy(data, self.recovery, into)
        self.assertEqual(os.listdir(into), ["secrets"])

    def test_a_restore_brings_no_time_of_a_vpn_group_back(self):
        """Somebody may have pressed Stop since that backup (Disk unlock, backlog 460)."""
        state = {"applied": {"a": 1700000000}, "unlock_groups": {"office": {"until": 0, "hours": 0, "by": "mira"}}}
        util.write_text(self.f.resolve_path(".kiwi-state.json"), json.dumps(state))
        data, into = backup.create_copy(self.fleet_with()), os.path.join(self.tmp, "back")
        for _again in range(2):                                 # (one that was cut off goes on)
            backup.restore_copy(data, self.recovery, into)
            self.assertEqual(json.loads(util.read_text(os.path.join(into, ".kiwi-state.json"))), {"applied": {"a": 1700000000}})

    def test_a_restore_cut_off_goes_on_and_another_network_is_never_touched(self):
        data = backup.create_copy(self.fleet_with("notes.txt"))
        _m, files = backup.read_copy(data)
        plain = {n[:-4]: ("plain of " + n).encode() for n in files if n.endswith(".age") and n != backup.storemod.FILE}
        kept = {n: b for n, b in files.items() if n in (backup.storemod.FILE, backup.storemod.RECIPIENTS)}
        into = os.path.join(self.tmp, "back")
        real, done = util.write_bytes, []

        def full_disk(path, blob, mode=0o644):
            if len(done) == 3:
                raise OSError(28, "No space left on device")
            done.append(path)
            real(path, blob, mode)
        with mock.patch.object(backup, "open_copy", lambda *a, **k: ("fleet.yaml", plain, kept)):
            with mock.patch.object(util, "write_bytes", full_disk), self.assertRaises(OSError):
                backup.restore_copy(data, "key", into)
            self.assertEqual(len(done), 3)
            name, wrote = backup.restore_copy(data, "key", into)                 # room again: the same command
            self.assertEqual(name, "fleet.yaml")
            for n, b in dict(plain, **kept).items():
                self.assertEqual(util.read_bytes(os.path.join(into, n)), b)
            with open(os.path.join(into, "fleet.yaml"), "wb") as f:              # it is somebody's network now
                f.write(b"changed since\n")
            with self.assertRaisesRegex(KiwiError, "holds a network already"):
                backup.restore_copy(data, "key", into)
            self.assertEqual(util.read_bytes(os.path.join(into, "fleet.yaml")), b"changed since\n")

    def test_a_cut_short_copy_identifies_no_recovery_key(self):
        data = backup.create_copy(self.fleet_with())
        self.assertIsNone(recovery._recovery_in(data[:100]))

    def test_a_removed_machines_key_does_not_count_against_a_current_copy(self):
        fleet = self.fleet_with()
        now = int(time.time())
        recovery.record_copy(fleet, hosts=["gone"], now=now)
        self.rotated(fleet)
        recovery.record_copy(fleet, fetched=True, now=now)
        self.assertIs(self.check(fleet)["ok"], True)

    def test_an_unreadable_key_replaces_the_previous_copys_fingerprint_with_unknown(self):
        from kiwiserver import cli
        f = self.fleet_with()
        recovery.record_copy(f, fetched=True, now=10)
        with mock.patch.object(recovery, "recovery_public", side_effect=OSError("cannot read the store")):
            recovery.record_copy(f, fetched=True, now=20)
        copy = cli.fleet_state(f)["copy"]
        self.assertEqual((copy["fetched"], copy["keys"]["fetched"]), (20, "?"))

    def test_a_failed_copy_note_warns_and_leaves_the_backup_usable(self):
        from kiwiserver import cli
        f = self.fleet_with()
        data = backup.create_copy(f)
        with mock.patch.object(cli, "change_state", side_effect=OSError("disk full")), mock.patch.object(util, "warn") as warn:
            recovery.record_copy(f, fetched=True, data=data)
        self.assertIn("disk full", warn.call_args[0][0])
        self.assertEqual(recovery._recovery_in(data), recovery.recovery_public(f))

    def test_a_copy_without_a_recovery_recipient_has_no_fingerprint(self):
        f = self.fleet_with()
        manifest, files = backup.read_copy(backup.create_copy(f))
        recipients = backup.storemod.RECIPIENTS
        self.assertIn(b"# recovery", files[recipients])
        files[recipients] = files[recipients].replace(b"# recovery", b"# office")
        data = backup.pack(manifest["fleet"], files)
        backup.read_copy(data)
        self.assertIsNone(recovery._recovery_in(data))


if __name__ == "__main__":
    unittest.main()
