"""What an update says and keeps when a part of it does not work: a bundle that was not made, a reboot held back, a save
beside a push (a review of the updates, 27 Dec 2026)."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from kiwi_test import own_network

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from kiwiserver import cli, control, facts, jobsummary, selfupdate, util  # noqa: E402


class Update(unittest.TestCase):
    def setUp(self):
        self.d = Path(self.enterContext(tempfile.TemporaryDirectory()))
        own_network(self)

    def node(self):
        c = control.Control(str(self.d / "fleet.yaml"), run_dir=str(self.d / "run"))
        c.store = mock.Mock()
        c.store.runtime.return_value = str(self.d)
        c.store.is_open.return_value = True
        return c

    def test_a_waiting_apply_gets_the_update_and_all_its_tries_when_a_person_asks(self):
        c = self.node()
        c.fleet_info = lambda: {"hosts": [{"name": "lime"}]}
        c.start = mock.Mock(return_value="next")
        c.audit = mock.Mock()
        rows = {"lime": {"state": "ok"}}

        def ended(action, user, said=""):
            Path(c.jobs_dir, "job.log").write_text(said)
            c._note_applied({"id": "job", "hosts": ["lime"], "action": action, "user": user})
        ended("apply", "anna")
        ended("apply", "control")
        self.assertEqual(c.waiting()["lime"]["tries"], 1)
        ended("update", "anna", "warning: lime is unreachable: skipped, nothing changed there\n")
        self.assertEqual((c.waiting()["lime"]["action"], c.waiting()["lime"]["tries"]), ("update", 0))
        ended("apply", "anna", ":: lime: applied\n")     # a plain apply cannot bring its newer images
        self.assertEqual(c.waiting()["lime"]["action"], "update")
        for _ in range(c.RETRIES):
            self.assertEqual(c._apply_who_is_back(rows), "next")
            c.start.assert_called_with("update", ["lime"], user="control", self_first=False)
            ended("update", "control")
        self.assertEqual(c.waiting(), {})
        self.assertIsNone(c._apply_who_is_back(rows))
        c.audit.assert_called_once()

    def test_an_update_in_its_own_window_is_no_retry(self):
        c = self.node()
        c.fleet_info = lambda: {"hosts": [{"name": "lime"}]}
        c.audit = mock.Mock()
        c._write_waiting({"lime": {"tries": c.RETRIES - 1, "action": "update", "user": "anna"}})
        log = Path(c.jobs_dir, "job.log")
        job = {"id": "job", "hosts": ["lime"], "user": "control", "action": "update", "until": 123}
        log.write_text(":: lime: applied\n")
        c._note_applied(job)
        self.assertEqual(c.waiting()["lime"]["tries"], c.RETRIES - 1)
        c.audit.assert_not_called()
        log.write_text(":: lime: update complete\n")
        c._note_applied(job)
        self.assertEqual(c.waiting(), {})

    def test_retrying_the_one_machine_left_is_still_a_network_update(self):
        from kiwiserver import cli
        c = self.node()
        c.controllers = lambda: []
        c.audit = mock.Mock()
        c.fleet_info = lambda: {"hosts": [{"name": "lime", "phase": "applied"}]}
        jobs = {}
        c._run = lambda meta, argv, secret=None: jobs.update({meta["id"]: cli.build_parser().parse_args(argv[len(c.kiwi):])})
        for names in ([], ["lime"]):
            jid = c.start("update", names, wait=True)
            c._write(dict(c.job(jid), state="failed"))
            start = c.start
            with mock.patch.object(c, "start", lambda *a, **k: start(*a, **k, wait=True)):
                again = jobs[c.again(jid)]
            self.assertEqual((again.hosts, again.network_update), (["lime"], not names))

    def test_a_missing_log_does_not_hold_the_next_try(self):
        c = self.node()
        c.fleet_info = lambda: {"hosts": [{"name": "lime"}]}
        c.start = mock.Mock(side_effect=["first", "next"])
        waiting, rows = {"lime": {"action": "update", "tries": 1}}, {"lime": {"state": "ok"}}
        c._write_waiting(waiting)
        self.assertEqual(c._apply_who_is_back(rows), "first")
        self.assertIsNone(c._apply_who_is_back(rows))
        with self.assertRaises(FileNotFoundError):
            c._note_applied({"id": "first", "hosts": ["lime"], "action": "update", "user": "control"})
        self.assertEqual(c.waiting(), waiting)
        self.assertEqual(c._apply_who_is_back(rows), "next")

    def test_a_shortened_log_keeps_the_end_of_each_update(self):
        log = jobsummary.Kept(4096)
        log.add(b"many lines\n" * 500 + b":: lime: update complete\n" + b"more lines\n" * 500)
        self.assertIn(b":: lime: update complete\n", log.text())

    def test_a_replaced_hand_over_cannot_be_claimed_or_cleared(self):
        c = self.node()
        c.start = mock.Mock()
        def request(first):
            selfupdate.hand_over(c.dir, "anna", "2.1.0", "2.2.0", 100, self_job=first)
        request("first")
        with mock.patch.object(control, "VERSION", "2.2.0"):
            c.job_id = lambda: request("other") or "job"
            self.assertIsNone(c.handed_tick(now=101))
            c.start.assert_not_called()
            self.assertNotIn("job", selfupdate.read(c.dir))
            c.job_id = lambda: "job"
            def refused(*a, **k):
                request("last")
                selfupdate.started(c.dir, "another", "2.2.0")
                raise util.KiwiError("closed")
            c.start.side_effect = refused
            with self.assertRaises(util.KiwiError):
                c.handed_tick(now=101)
            self.assertEqual(selfupdate.read(c.dir)["job"], "another")

    def test_kiwi_server_shows_why_an_update_is_unfinished(self):
        from kiwiserver import ui
        lines = [":: Updating the network", ":: lime: update held: repo/photo went back", ":: pear: update complete"]
        summary = jobsummary.summarize(["lime", "pear"], lines, "failed")
        bar = ui.bar_job({"id": "", "action": "update", "state": "failed", "summary": summary})
        self.assertEqual((bar["title"], bar["count"]), ("Update unfinished", "1 of 2"))
        self.assertIn("repo/photo went back", ui.job_ended("Updating the network…", False, "\n".join(lines)))

    def test_an_earlier_hold_that_finished_is_not_the_failed_machine(self):
        from kiwiserver import ui
        lines = [":: gate: update held: photo", ":: gate: update complete", ":: desk: update held: music"]
        self.assertEqual(ui.job_ended("Updating…", False, "\n".join(lines)), "Update unfinished on desk: music")

    def test_an_unreadable_queue_is_not_replaced_by_a_new_order(self):
        c = self.node()
        c._agent_keys = lambda: {"lime": "key"}
        util.write_text(c.orders_path, "[")
        with self.assertRaisesRegex(util.KiwiError, "list of jobs"):
            c.order("lime", "update")
        self.assertEqual(util.read_text(c.orders_path), "[")

    def test_a_result_after_losing_the_queue_is_kept_once(self):
        c = self.node()
        for client in (False, True):
            for _ in range(2):
                c._orders_out("lime", b"kiwi-done a1 1 failed\n", client=client)
            row, = [o for o in c.orders("lime") if bool(o.get("client")) == client]
            self.assertEqual((row["id"], row["rc"], row["said"]), ("a1", 1, "failed"))

    def test_an_update_order_says_what_waits(self):
        c = self.node()
        c._agent_keys = lambda: {"lime": "key"}
        c.audit = mock.Mock()
        order = c.order("lime", "update")
        c._orders_out("lime", ("kiwi-done %s 75 images: a=new repo/photo=no-space\n" % order["id"]).encode())
        answer = c.orders()[0]
        self.assertEqual(answer["state"], "waiting")
        self.assertIn("repo/photo", answer["said"])
        self.assertIn("six hours", answer["said"])
        self.assertNotIn("no-space", answer["said"])
        self.assertFalse(c._orders_out("lime", b""))

    def test_an_order_that_kept_the_earlier_image_is_unfinished(self):
        from kiwiserver import cli, controlsync
        c = self.node()
        c._agent_keys = lambda: {"lime": "key"}
        c.audit = mock.Mock()
        order = c.order("lime", "update")
        c._orders_out("lime", ("kiwi-done %s 0 images: a=current repo/photo=held\n" % order["id"]).encode())
        answer = c.orders()[0]
        self.assertEqual(answer["state"], "waiting")
        self.assertIn("repo/photo", answer["said"])
        self.assertIn("failed before", answer["said"])
        self.assertNotIn("six hours", answer["said"])
        self.assertIn("unfinished", c.audit.call_args.args[1])
        with mock.patch.object(controlsync, "order_api", return_value=order), mock.patch.object(controlsync, "orders_api", return_value=[answer]) as ask, \
                mock.patch.object(time, "sleep"), mock.patch.object(util, "say") as say, self.assertRaises(SystemExit) as ended:
            cli.cmd_control(cli.build_parser().parse_args(["control", "order", c.fleet_path, "lime", "update"]))
        self.assertNotEqual(ended.exception.code, 0)
        ask.assert_called_once()
        self.assertIn(answer["said"], say.call_args.args[0])

    def test_the_network_job_names_the_control_nodes_job_after_a_restart(self):
        def node():
            c = self.node()
            c.fleet_info = lambda: {"hosts": [{"name": "lime", "phase": "applied"}]}
            c.controllers = lambda: []

            def finish(meta, *args):
                meta.update(state="ok", started=c.clock(), ended=c.clock(), rc=0)
                c._write(meta)
            c._run = finish
            start = c.start
            c.start = lambda *a, **kw: start(*a, **dict(kw, wait=True))
            c.audit = mock.Mock()
            return c
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "lime"}), mock.patch.object(control, "VERSION", "2.1.0"):
            c = node()
            c.newest_release = lambda: "2.2.0"
            first = c.start("update", wait=True)
            self.assertEqual((c.job(first)["action"], c.job(first)["state"]), ("self-update", "ok"))
            with mock.patch.object(control, "VERSION", "2.2.0"):
                back = node()
                job = back.job(back.handed_tick())
            self.assertEqual((job["action"], job["hosts"], job.get("self_job"), job["state"]), ("update", ["lime"], first, "ok"))
            # handed over by the release before, which did not write whose job it was: it starts all the same
            c = node()
            c.newest_release = lambda: "2.2.0"
            selfupdate.hand_over(c.dir, "admin", "2.1.0", "2.2.0", time.time())
            with open(selfupdate._path(c.dir)) as fh:
                old = json.load(fh)
            del old["self_job"]
            util.write_text(selfupdate._path(c.dir), json.dumps(old), 0o600)
            with mock.patch.object(control, "VERSION", "2.2.0"):
                back = node()
                self.assertEqual(back.job(back.handed_tick())["action"], "update")

    def test_partial_render_is_retried(self):
        from kiwiserver import pieces
        c = self.node()
        c._rev = lambda: "rev"
        c._env = lambda: {}
        c._agent_keys = lambda: {"lime": "key"}
        os.makedirs(c.reports_dir)
        Path(c.reports_dir, "lime.txt").write_text("kiwi-engine agent 10\nkiwi-engine runs a b\n")
        # the line that names the machine is not always the last one on stderr
        partial = subprocess.CompletedProcess([], 1, "other c d\n", "error: no bundle for: lime\nwarning: something after it\n")
        ok = subprocess.CompletedProcess([], 0, "lime a b\n", "")
        with mock.patch.object(subprocess, "run", side_effect=[partial, ok]) as make, \
                mock.patch.object(pieces, "read_sums", return_value={"plain": "a", "secret": "b"}):
            c.publish(wait=True)
            first = c.engine()["lime"]
            c._pieces_failed = -1e9
            c.publish(wait=True)
            self.assertEqual(make.call_count, 2)        # the network did not change: made again all the same
            self.assertEqual((first["state"], first["said"]), ("failed", "its bundle could not be made"))
            self.assertEqual(c.engine()["lime"]["state"], "current")
        # failed again, then a run that made it and failed for another reason, without naming who
        c._pieces_missing = {"lime"}
        c._pieces_stamp, c._pieces_failed = None, -1e9
        other = subprocess.CompletedProcess([], 1, "lime a b\n", "error: something else\n")
        with mock.patch.object(subprocess, "run", return_value=other), \
                mock.patch.object(pieces, "read_sums", return_value={"plain": "a", "secret": "b"}):
            c.publish(wait=True)
            self.assertEqual(c.engine()["lime"]["state"], "current")

    def test_a_postponed_reboot_is_not_done(self):
        line = ":: lime: its OS update waits for a reboot, but its backup runs (kn-backup.service): not rebooted (its maintenance window reboots it)"
        step = jobsummary.summarize(["lime"], [line], "ok")["steps"][0]
        self.assertEqual(step["state"], "failed")       # as "not rebooted: ..." is: the machine is here, its reboot did not come
        self.assertIn("its backup runs", step["error"])
        step = jobsummary.summarize(["lime"], [":: lime: its OS update waits for a reboot: rebooting it"], "running")["steps"][0]
        self.assertEqual(step["state"], "running")

    def test_release_warning_after_two_misses(self):
        c = self.node()
        c.newest_release = mock.Mock(side_effect=["", "", "1.0.0", "", ""])
        c.newest_major = lambda: ""
        for i, silent in enumerate((False, True, False, False, True)):
            c.release_tick(now=1 + i * c.RELEASE_EVERY)
            self.assertEqual(c.release_state()["silent"], silent, i)

    def test_push_cannot_split_a_save(self):
        c = self.node()
        with (self.d / ".push.lock").open("a") as push:
            def check():
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)
            c.save_fleet = check
            c.store.sync.side_effect = check
            c._save()
            self.assertEqual(c.store.sync.call_count, 1)
            fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)        # given back

    def test_every_store_sync_and_read_waits_for_a_push(self):
        """Every store sync of the page, its reload of a push and its export hold the lock the SSH push holds (Gemini F)."""
        import inspect
        c = self.node()
        src = inspect.getsource(control.Control)
        self.assertEqual(src.count("self.store.sync()"), 1)           # only inside _sync_store
        held = []

        def look(*_a, **_k):
            with (self.d / ".push.lock").open("a") as push:
                try:
                    fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    held.append(False)
                except BlockingIOError:
                    held.append(True)
            return "x"
        c.store.sync.side_effect = look
        c._sync_store()
        with mock.patch.object(c, "_reload_held", look):
            c._reload()
        c.locked = lambda: True
        with mock.patch("kiwiserver.controlsync.node_digest", look):
            c.export()
        self.assertEqual(held, [True, True, True])

    @contextlib.contextmanager
    def stalled(self):
        """A push over SSH that holds its lock and does not go on."""
        with (self.d / ".push.lock").open("a") as push:
            fcntl.flock(push, fcntl.LOCK_EX)
            yield

    def ends(self, do):
        """What `do` raised, or gave. It has to end while the push still holds the lock."""
        got = []

        def run():
            try:
                got.append(do())
            except Exception as e:      # noqa: BLE001 - looked at by the caller
                got.append(e)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        t.join(8)
        self.assertTrue(got, "it still waits for the push")
        return got[0]

    def test_a_stalled_push_holds_no_save_for_ever(self):
        c = self.node()
        c.PUSH_WAIT = 0.2
        c.locked, c._pushed = lambda: False, lambda: False
        said = "not saved on the control node's disk: a controller's sync is not finished. Try again in a moment"
        with self.stalled(), mock.patch.object(c, "_save_fleet") as fleet, mock.patch.object(c, "_reload_held") as opened:
            for do in (c.save_fleet, c._sync_store, c._save, c._change_ends, c._reload):
                c._unsaved = ""
                e = self.ends(do)
                self.assertIsInstance(e, util.Unsaved, do)      # (the page says it: web.not_done)
                self.assertEqual(str(e), said)
                self.assertEqual(bool(c._unsaved), do != c._reload)
            c._unsaved = "a controller's sync is not finished"
            self.ends(c.save_again)
            self.assertEqual(c.unsaved()["text"], "In memory only: a controller's sync is not finished. Saving is tried again every minute.")
            for x in (fleet, c.store.sync, opened):             # never without the lock
                x.assert_not_called()
        with mock.patch.object(c, "_save_fleet"):
            c.save_again()                                      # the push ended: the loop's next round
        self.assertEqual((c._unsaved, c.store.sync.call_count), ("", 1))

    def test_a_stalled_push_and_what_it_brings(self):
        """The files it replaces are not opened meanwhile, and nothing is changed on the older ones."""
        c = self.node()
        c.PUSH_WAIT = 0.2
        c.locked, c._pushed, c._key, c._waits = lambda: False, lambda: True, lambda: "key", lambda: ""
        with self.stalled(), mock.patch.object(c, "_reload_held") as opened:
            for how in ({}, {"wait": False}, {"timeout": 0.3}):
                self.assertEqual(self.ends(lambda: c.reload_if_pushed(**how)), "busy")
                self.assertFalse(c.lock.locked())
            self.assertEqual(str(self.ends(c._change_begins)),
                             "a controller's sync is not finished: nothing was changed. Try again in a moment")
            opened.assert_not_called()

    def test_a_sync_that_came_in_while_a_save_waited_for_the_next_one(self):
        """The change cannot be saved any more: the answer and Overview give the same reason."""
        c = self.node()
        c.PUSH_WAIT = 0.2
        c.locked, c._pushed = lambda: False, lambda: True
        with self.stalled():
            e = self.ends(c._change_ends)
        self.assertEqual(str(e), "not saved on the control node's disk: a controller's network data came in between. Do it again")
        self.assertEqual(c._unsaved, "a controller's network data came in between")

    def test_nothing_is_written_over_half_of_a_push(self):
        """A push that replaced only one of the files, in the moment before the lock: the other one is not written either."""
        c = self.node()
        c.locked, c._pushed, c._unsaved = lambda: False, mock.Mock(side_effect=[False, True, True]), "No space left on device"
        with mock.patch.object(c, "_save_fleet") as fleet:
            c.save_again()                      # (it looks before it has the lock, and after)
            fleet.assert_not_called()
        c.store.sync.assert_not_called()
        self.assertEqual(c._unsaved, "a controller's network data came in between")
        c._pushed, c.store.changed.return_value = lambda: True, False
        with mock.patch.object(c, "_save_fleet"):
            c._save()                           # nothing changed here: nothing to refuse

    def test_a_job_waits_for_a_push_no_longer_than_a_change_does(self):
        """It holds the node's lock meanwhile. Its 300 seconds are for that lock, which another job may hold."""
        c = self.node()
        c.PUSH_WAIT = 0.2
        c.locked, c._pushed, c._key = lambda: False, lambda: True, lambda: "key"
        with self.stalled():
            self.assertEqual(self.ends(lambda: c.reload_if_pushed(timeout=c.PUSHED_WAIT)), "busy")

    def test_an_enrolment_beside_a_stalled_push_names_it(self):
        c = self.node()
        c.PUSH_WAIT = c.EXPORT_WAIT = 0.2
        c.locked, c._pushed, c._key = lambda: False, lambda: True, lambda: "key"
        with self.stalled():
            e = self.ends(c._can_change)
        self.assertIsInstance(e, util.Unsaved)
        self.assertEqual(str(e), "a controller's sync is not finished: nothing was changed. Try again in a moment")

    def test_an_export_reads_again_when_a_file_goes_meanwhile(self):
        """Also when no job runs: a command on the control node does not hold the page's lock."""
        from kiwiserver import controlsync
        c = self.node()
        c.locked = lambda: True
        name = controlsync.ON_NODE[0]
        (self.d / name).write_bytes(b"x")
        real, went = util.read_bytes, []

        def read(path, *a):
            if not went:
                went.append(path)
                raise FileNotFoundError(path)
            return real(path, *a)
        with mock.patch.object(util, "read_bytes", read):
            self.assertEqual(c.export()[1], {name: b"x"})
        self.assertFalse(c.lock.locked())

    def test_an_export_beside_a_stalled_push_says_so(self):
        c = self.node()
        c.EXPORT_WAIT = 0.2
        c.locked = lambda: True
        with self.stalled(), mock.patch("kiwiserver.controlsync.node_digest") as read:
            free = self.ends(c.export)
            with c.lock.anyway():               # (a job holds the node)
                held = self.ends(c.export)
            read.assert_not_called()
        for e in (free, held):
            self.assertIsInstance(e, util.KiwiError)
            self.assertEqual(str(e), "the network data is being written just now: ask again in a moment")

    def test_every_read_of_an_export_beside_a_job_has_the_lock(self):
        from kiwiserver import controlsync
        c = self.node()
        c.EXPORT_WAIT = 0.2
        name = controlsync.ON_NODE[0]
        (self.d / name).write_bytes(b"x")
        held, real = [], util.read_bytes

        def read(path, *a):
            with (self.d / ".push.lock").open("a") as push:
                try:
                    fcntl.flock(push, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    held.append(False)
                except BlockingIOError:
                    held.append(True)
            if len(held) == 2:                  # (a job's own command replaces files without the lock: gone for a moment)
                raise FileNotFoundError(path)
            return real(path, *a)
        with c.lock.anyway(), mock.patch.object(util, "read_bytes", read):
            _revision, files = c.export()
        self.assertEqual(files, {name: b"x"})
        self.assertEqual(held, [True] * 4)

    def test_the_line_of_failed_bundles_names_every_one(self):
        """publish() takes the machines of that line for all that failed: the command goes through every machine first."""
        from kiwiserver import cli, zone
        hosts = [mock.Mock(overrides={}) for _ in range(3)]
        for h, n in zip(hosts, ("fig", "lime", "pear")):
            h.name = n
        fleet = mock.Mock(dir=str(self.d), hosts={}, resolve_path=lambda rel: "%s/%s" % (self.d, rel))
        fleet.select.return_value = hosts
        renderer = mock.Mock()
        renderer.pieces.side_effect = [util.KiwiError("a"), None, util.KiwiError("b")]
        with mock.patch.multiple(cli, load=lambda _a: (fleet, {}, None), Renderer=lambda *_a: renderer, out_dir_for=mock.Mock(),
                                 make_tc=mock.Mock(), media_dir_for=mock.Mock(), check=lambda *_a, **_k: [],
                                 host_cert_files=lambda *_a: {}, ring_tree_files=lambda *_a: {}), \
                mock.patch.object(zone, "keep"), mock.patch.object(util, "error"), mock.patch.object(cli.oauth, "reconnect"), \
                self.assertRaisesRegex(util.KiwiError, "^no bundle for: fig, pear$"):
            cli.cmd_pieces(mock.Mock(hosts=[], out=str(self.d)))

    def test_a_failed_pull_is_not_called_a_full_disk(self):
        missed = facts.parse("now=100\nupdate_missed=repo/photo\n", local_now=100)
        note = next(p for p in facts.assess(missed)[1] if p["key"] == "update-missed")
        self.assertNotIn("full", note["text"] + note["line"])
        self.assertIn("the pull failed", note["text"])


class CheckingImages(unittest.TestCase):
    """The mark that keeps the earlier images until the update's checks passed: written, cleared, and never a fault of its own."""

    def run_it(self, script, job):
        script = (script % job).replace("/var/lib/kiwi-server", self.d).replace("/run/kiwi-apply.lock", self.d + "/apply.lock")
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""))

    def test_only_its_own_update_clears_it_and_a_lost_one_is_no_fault(self):
        self.d = self.enterContext(tempfile.TemporaryDirectory())
        mark = Path(self.d, "checking-images")
        self.run_it(cli.CHECK_IMAGES, "aa")
        self.run_it(cli.CHECK_IMAGES, "bb")         # a later update
        self.run_it(cli.IMAGES_CHECKED, "aa")
        self.assertEqual(mark.read_text(), "bb\n")
        self.run_it(cli.IMAGES_CHECKED, "bb")
        self.assertFalse(mark.exists())
        self.run_it(cli.IMAGES_CHECKED, "bb")       # a master in RAM comes back without it


if __name__ == "__main__":
    unittest.main()
