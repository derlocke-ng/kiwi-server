"""Delete a network (netdelete.py): every machine of a made-up network erased in its order, against wipe.py's stand-ins.
No machine and no disk is touched."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
from kiwiserver import backup, cli, controlsync, netdelete, remote, ui, util, wipe  # noqa: E402
from test_kiwiserver import Base, StoreBase, have  # noqa: E402

MOUNT_OF = getattr(netdelete, "_mount_of", None)
FOUND = {"tool": True, "ram": False, "system": [{"dev": "/dev/vda4", "uuid": "1111-22", "slots": 1, "at": ""}], "open": [], "data": [],
         "plain": [], "missing": [], "twice": [], "also": [], "other": [], "boot": []}


class TestDeleteNetwork(Base):
    def setUp(self):
        super().setUp()
        self.gone, self.down, self.plain, self.stuck, self.ways = [], set(), set(), None, []
        self.keep, self.net_dir = os.path.join(self.tmp, "kept"), os.path.join(self.tmp, "orchard")
        self.lost, self.server, self.other = {}, None, set()          # (`other`: these have another disk by now)
        os.makedirs(self.keep)

        def erase(host, tgt, found, mark, options=()):
            if host.name == self.stuck:
                raise wipe.Nothing("%s: nothing" % host.name)
            self.gone.append(host.name)
            self.ways.append((tgt, options))
            return {"gone": ["1111-22"], "left": [], "unsure": []}
        for target, name, new in (
                (remote, "answering", lambda h: None if h.name in self.down | set(self.gone) else "core@" + h.name),
                (remote, "run", lambda *a, **k: b""), (cli, "forward_to_control", lambda *a, **k: False),
                (wipe, "look", lambda h, tgt, mark, was=None, options=(): self.disks(h.name)), (wipe, "erase", erase), (wipe, "ask", self.asked),
                (wipe, "only_here", lambda f, r, m, name, seen, state=None: self.lost.get(name, [])),
                (backup, "has_store", lambda f: True), (backup, "create_copy", lambda f: b"a network backup"),
                (backup, "shortfalls", lambda f, d: []), (backup, "read_copy", self.opened), (netdelete, "_sealed", lambda f: "key"),
                (netdelete, "_for_recovery", lambda *a: None), (netdelete, "_mount_of", lambda p: ("ext4", "/dev/vda4"))):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.read = []

    def opened(self, data):
        self.read.append(data)
        return {}, {}

    def disks(self, name):
        if name in self.other:
            return dict(FOUND, system=[dict(FOUND["system"][0], uuid="9999-99")])
        return dict(FOUND, system=[], open=[{"dev": "/dev/vda1", "at": "/"}]) if name in self.plain else FOUND

    def asked(self, fleet, roles, ms, name, ssh=None, say=None, state=None, options=None):
        given = (ssh or {}).get(name)           # (a way kept from before the last master went: it answers there)
        up = bool(given) or name not in self.down | set(self.gone)
        return {"tgt": (given or "core@" + name) if up else None, "found": self.disks(name) if up else None, "why": "", "snaps": None, "stores": {},
                "offsite": set(), "copies": {}, "server": self.server, "why_not": "", "theirs": {}, "moved": False}

    def net(self, names=("fig", "plum", "quince")):
        os.makedirs(self.net_dir, exist_ok=True)
        path = os.path.join(self.net_dir, "fleet.yaml")
        import yaml
        util.write_text(path, yaml.safe_dump({"defaults": self.base_defaults(), "hosts": {n: {} for n in names}}, sort_keys=False))
        cli.config.Fleet.load(path).seed()              # (made at the first use: its line would stand beside the JSON)
        return path

    def cli(self, *args, stdin="", tty=False):
        out, err, given = io.StringIO(), io.StringIO(), io.StringIO(stdin)
        given.isatty = lambda: tty
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch.object(sys, "stdin", given):
            try:
                rc = cli.main(["delete-network"] + list(args))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue() + err.getvalue()

    def test_only_with_its_name_and_a_word_on_the_backup(self):
        path = self.net()
        for words, said in ((["--name", "orchard"], "--no-backup"), (["--no-backup"], "not confirmed"), (["--no-backup", "--yes"], "not confirmed"),
                            (["--no-backup", "--name", "kiwi"], "not confirmed"),
                            (["--backup", self.net_dir, "--skip-key", "--name", "orchard"], "own folder"),
                            (["--backup", "/nowhere", "--skip-key", "--name", "orchard"], "no folder")):
            rc, out = self.cli(path, *words)
            self.assertEqual(rc, 1, out)
            self.assertIn(said, out)
        self.assertEqual(self.gone, [])

    def test_all_of_them_after_the_backup_is_kept(self):
        path = self.net()
        rc, out = self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(self.gone), ["fig", "plum", "quince"])
        self.assertEqual(len(os.listdir(self.keep)), 1)
        self.assertEqual(self.read, [b"a network backup"])          # (read again from the file, and opened)
        self.assertIn("the network orchard is deleted", out)
        self.assertTrue(os.path.isfile(path))               # the folder is the person's

    # ---- the recovery key opens the network backup before the first machine goes (the owner, 25 Dec 2026) ----
    KEY = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

    def keyed(self, right=True, opens=True):
        """The store's comparison and the opening of the file, as stand-ins: [(path, key)] that it was opened with. `opens`: True, False
        (not its recovery key) or what opening it raises."""
        tried = []

        def opened(path, key):
            tried.append((path, key))
            if opens is False:
                raise netdelete._not_the_key()          # (as open_kept says it)
            if opens is not True:
                raise opens
        for name, new in (("is_the_key", lambda f, k: right and k == self.KEY), ("open_kept", opened)):
            p = mock.patch.object(netdelete, name, new)
            p.start()
            self.addCleanup(p.stop)
        return tried

    def nowhere(self, path, key):
        """The key is in no file of the network's folder or of the backup's, its state and secret store included."""
        for top in (os.path.dirname(path), self.keep):
            for d, _s, files in os.walk(top):
                for x in files:
                    with open(os.path.join(d, x), "rb") as fh:
                        self.assertNotIn(key.encode(), fh.read(), x)

    def test_the_right_key_opens_the_backup_before_the_first_machine(self):
        path, tried = self.net(), self.keyed()
        order = []
        with mock.patch.object(wipe, "erase", lambda h, *a, **k: order.append(h.name) or {"gone": ["1111-22"], "left": [], "unsure": []}):
            rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin=self.KEY.lower() + "\n")
        self.assertEqual(rc, 0, out)
        self.assertEqual(sorted(order), ["fig", "plum", "quince"])
        kept = os.path.join(os.path.realpath(self.keep), os.listdir(self.keep)[0])
        self.assertEqual(tried, [(kept, self.KEY)])                 # (once, the file as written, the key as pasted in one piece)
        self.assertIn("It was checked with the recovery key", out)
        self.assertEqual(out.splitlines()[-1], ":: the network backup is in %s: checked with the recovery key" % kept)       # (the last line too)
        self.assertNotIn("not checked", out)
        self.assertNotIn(self.KEY, out.upper())
        self.assertTrue(cli.fleet_state(cli.config.Fleet.load(path))["delete"]["opened"])
        self.nowhere(path, self.KEY)

    def test_the_key_is_read_before_anything_runs_that_could_read_stdin(self):
        """The lab, 25 Dec 2026: ssh of the sync and of the look took the key from stdin before it was read, and the run said there was none.
        The outside review the same day: loading the network starts ssh-keygen, git and systemd-run, before the sync."""
        path, tried = self.net(), self.keyed()
        load = cli.load

        def eats(*a, **k):
            sys.stdin.read()            # (as a child process that inherits stdin does)
            return load(*a, **k)
        with mock.patch.object(cli, "load", eats):
            rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin=self.KEY + "\n")
        self.assertEqual((rc, len(tried)), (0, 1), out)

    def test_with_a_wrong_key_nothing_is_started_or_contacted(self):
        """The outside review, 25 Dec 2026: a wrong key was found after the network was loaded, a newer copy sent to the control node
        and every machine asked. Now nothing of that has happened: no child process, no sync, no machine, no file, no store sealed."""
        path, pushed, asked, sealed = self.net(), mock.Mock(), [], []
        self.joined(["fig", "plum", "quince"], pulled=lambda d, n: None, pushed=pushed)
        self.keyed(right=False)
        with mock.patch.object(cli, "load", side_effect=AssertionError("loaded")) as loaded, \
                mock.patch.object(wipe, "ask", lambda *a, **k: asked.append(a)), \
                mock.patch.object(netdelete, "_sealed", lambda f: sealed.append(f) or "key"):
            rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin="AGE-SECRET-KEY-1OTHER\n")
        self.assertEqual((rc, loaded.call_count, pushed.call_count, asked, sealed, os.listdir(self.keep)), (1, 0, 0, [], [], []), out)
        self.assertIn("that is not this network's recovery key: nothing was erased", out)

    def test_a_dry_run_asks_for_no_key(self):
        path = self.net()
        self.keyed()
        rc, out = self.cli(path, "--backup", self.keep, "--dry-run")
        self.assertEqual((rc, self.gone), (0, []), out)

    def test_a_recovery_key_replaced_by_the_sync_erases_nothing(self):
        path, opened = self.net(), self.keyed()
        pulled = mock.Mock(return_value=1)
        self.joined(["fig", "plum", "quince"], pulled=pulled)
        with mock.patch.object(netdelete, "is_the_key", lambda f, key: key == self.KEY and not pulled.called):
            rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin=self.KEY + "\n")
        self.assertTrue(pulled.called)
        self.assertIn("not this network's recovery key", out)
        self.assertEqual((rc, self.gone, opened, os.listdir(self.keep)), (1, [], [], []), out)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))

    def test_a_wrong_key_erases_nothing(self):
        path = self.net()
        tried = self.keyed(right=False)
        rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin="AGE-SECRET-KEY-1OTHER\n")
        self.assertEqual((rc, self.gone, tried, os.listdir(self.keep)), (1, [], [], []), out)       # (before the file is even written)
        self.assertIn("that is not this network's recovery key: nothing was erased. Give it again, or --skip-key", out)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))
        self.assertNotIn("OTHER", out)

    def test_a_file_the_key_does_not_open_is_not_left_as_a_backup(self):
        """The outside review, 25 Dec 2026: a network backup written and then not opened stayed in the folder, as if it were one. It is
        removed, as anything else this run wrote and could not check; stopped (Ctrl+C, Stop in Kiwi Server) the same."""
        path = self.net()
        for opens, said in ((False, "not this network's recovery key: nothing was erased"), (KeyboardInterrupt, ""),
                            (util.KiwiError("the network backup does not open"), "does not open")):
            with self.subTest(opens=opens):
                tried = self.keyed(opens=opens)
                rc, out = self.cli(path, "--backup", self.keep, "--key-stdin", "--name", "orchard", stdin=self.KEY + "\n")
                self.assertEqual((rc, self.gone, len(tried), os.listdir(self.keep)), (130 if opens is KeyboardInterrupt else 1, [], 1, []), out)
                self.assertIn(said, out)
                self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))
                self.nowhere(path, self.KEY)

    def test_skipped_it_goes_on_and_says_so(self):
        path = self.net()
        tried = self.keyed()
        rc, out = self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")
        self.assertEqual((rc, sorted(self.gone), tried), (0, ["fig", "plum", "quince"], []), out)
        self.assertIn("It was not checked with the recovery key: this computer does not have it", out)
        self.assertTrue(out.splitlines()[-1].endswith(": not checked with the recovery key: this computer does not have it"), out)
        self.assertFalse(cli.fleet_state(cli.config.Fleet.load(path))["delete"]["opened"])

    def test_without_a_terminal_a_script_says_which(self):
        path = self.net()
        self.keyed()
        for words, said in (([], "--key-stdin gives it on stdin, --skip-key leaves that out"), (["--key-stdin"], "no recovery key on stdin"),
                            (["--key-stdin", "--skip-key"], "either --key-stdin or --skip-key")):
            with self.subTest(words):
                rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard", *words)
                self.assertEqual((rc, self.gone, os.listdir(self.keep)), (1, [], []), out)
                self.assertIn(said, out)
        rc, out = self.cli(path, "--no-backup", "--skip-key", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("go with --backup", out)

    def test_at_a_terminal_it_is_asked_first_and_again_until_it_is_right_or_enter_alone(self):
        """Asked before anything starts, again after a wrong one; only Enter alone leaves it out. Spaces (pasted by mistake, unseen
        without echo) are no key: the outside review, 25 Dec 2026, saw them taken as Enter."""
        for answers, opened in ((["AGE-SECRET-KEY-1OTHER", " \t ", self.KEY], True), (["   ", ""], False)):
            with self.subTest(opened=opened):
                self.gone, path = [], self.net()
                for n in os.listdir(self.keep):
                    os.unlink(os.path.join(self.keep, n))
                tried, given, events, load = self.keyed(), list(answers), [], cli.load
                with mock.patch.object(netdelete.getpass, "getpass", lambda prompt: events.append(prompt) or given.pop(0)), \
                        mock.patch.object(cli, "load", lambda *a, **k: events.append("load") or load(*a, **k)):
                    rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard", tty=True)
                self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "plum", "quince"]), out)
                prompts = [e for e in events if e != "load"]
                self.assertEqual(events[:len(answers)], prompts)            # (every question before the network is even loaded)
                self.assertEqual(len(prompts), len(answers))
                self.assertIn("Enter alone skips", prompts[0])
                self.assertIn("that is not this network's recovery key. Type it again, or press Enter alone to go on without it", out)
                self.assertEqual([k for _p, k in tried], [self.KEY] if opened else [])
                self.assertIn("It was checked with the recovery key" if opened else "It was not checked with the recovery key", out)
                self.assertNotIn(self.KEY, out)

    def test_at_a_terminal_the_end_of_input_erases_nothing(self):
        path = self.net()
        self.keyed()
        for stop, code, said in ((EOFError, 1, "no recovery key given: nothing was erased"), (KeyboardInterrupt, 130, "")):
            with self.subTest(stop=stop), mock.patch.object(netdelete.getpass, "getpass", side_effect=stop):
                rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard", tty=True)
                self.assertEqual((rc, self.gone, os.listdir(self.keep)), (code, [], []), out)
                self.assertIn(said, out)
                self.assertNotIn("Traceback", out)

    def test_skipping_the_key_still_requires_a_store(self):
        path = self.net()
        with mock.patch.object(backup, "has_store", return_value=False):
            rc, out = self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")
        self.assertIn("this network has no secret store", out)
        self.assertEqual((rc, self.gone, os.listdir(self.keep)), (1, [], []), out)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))

    def test_a_network_without_a_secret_store_is_refused_plainly(self):
        """The outside review, 25 Dec 2026: the key was compared with a list of keys that is not there, and Python's error came out."""
        path = self.net()           # (its secrets are files: no secret store, no recovery key)
        for words, tty in ((["--key-stdin"], False), ([], True)):
            with self.subTest(tty=tty), mock.patch.object(netdelete.getpass, "getpass", side_effect=AssertionError("asked")):
                rc, out = self.cli(path, "--backup", self.keep, "--name", "orchard", *words, stdin=self.KEY + "\n", tty=tty)
                self.assertEqual((rc, self.gone, os.listdir(self.keep)), (1, [], []), out)
                self.assertIn("this network has no secret store", out)

    def test_its_window_asks_for_the_key_and_says_whether_it_was_checked(self):
        place = ui.delete_key_place({"name": "orchard"})
        form = next(p for p in place["parts"] if p["kind"] == "form")
        self.assertEqual([(f["name"], f["kind"]) for f in form["fields"]], [("recovery", "password")])
        self.assertEqual((form["title"], form["desc"], form["submit"]["label"], form["submit"]["do"]),
                         ("Check recovery key", "Proves it opens the network backup first", "Check", "delete-key:"))
        self.assertIn("only way back", form["info"])
        self.assertIn(("Skip", "delete-key-skip:"), [x for p in place["parts"] for x in p.get("links") or []])
        self.assertIn("Without it, the network backup stays unchecked.", [p.get("text") for p in place["parts"]])
        # (a wrong key: an error where it happened, as docs/design/look.md says them, not a grey note)
        wrong = ui.delete_key_place({"name": "orchard"}, ui.DELETE_KEY_WRONG)["parts"][0]
        self.assertEqual(wrong["kind"], "group")
        self.assertEqual((wrong["rows"][0]["title"], wrong["rows"][0]["sub"], wrong["rows"][0]["icon"][1]),
                         ("Wrong recovery key", "Not this network's key. Nothing was erased.", "bad"))
        q = {"name": "orchard", "rows": [], "folder": "~/orchard", "rented": []}
        for opened, info in ((True, ui.DELETE_OPENED), (False, ui.DELETE_KEPT)):
            rows = {r["title"]: r for p in ui.delete_progress(q, {}, ended="done", kept="/k/orchard.tar", opened=opened)["parts"] for r in p.get("rows") or []}
            self.assertEqual((rows["Network backup"]["sub"], rows["Network backup"]["info"]), ("/k/orchard.tar", info))
            self.assertEqual(rows["Recovery key"]["sub"], "Checked: it opens the network backup" if opened else "Not checked")

    def test_a_backup_that_is_not_whole_erases_nothing(self):
        path = self.net()
        with mock.patch.object(backup, "shortfalls", lambda f, d: ["a file is missing"]):
            self.assertEqual(self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")[0], 1)
        self.assertEqual(self.gone, [])

    def test_a_typo_in_leave_erases_nothing(self):
        path = self.net()
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--leave", "fig,plmu")
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("no such machine: plmu", out)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))

    def test_a_silent_or_plain_machine_stops_it_before_the_first(self):
        path = self.net()
        for where in (self.down, self.plain):
            where.add("quince")
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
            self.assertEqual(rc, 1)
            self.assertIn("--leave quince", out)
            self.assertEqual(self.gone, [])
            where.clear()
        self.down.add("plum")
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--leave", "plum")
        self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "quince"]), out)
        self.assertIn("without plum", out)

    def test_cut_off_it_goes_on_with_the_ones_that_are_left(self):
        path = self.net()
        self.stuck = "plum"
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig"]), out)
        self.assertNotIn("fig", util.read_text(path))
        self.assertIn("plum", util.read_text(path))
        self.stuck = None
        rc, out = self.cli(path, "--name", "orchard")       # what stays is asked anew on every run
        self.assertEqual((rc, self.gone), (1, ["fig"]), out)
        self.assertIn("--no-backup", out)
        rc, out = self.cli(path, "--name", "orchard", "--backup", self.keep, "--skip-key")        # and done on that run
        self.assertEqual((rc, self.gone, len(os.listdir(self.keep))), (0, ["fig", "plum", "quince"], 1), out)

    def test_a_kept_file_that_went_away_counts_for_nothing(self):
        path = self.net()
        self.stuck = "plum"
        self.assertEqual(self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")[0], 1)
        for n in os.listdir(self.keep):
            os.unlink(os.path.join(self.keep, n))
        self.stuck = None
        rc, out = self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")
        self.assertEqual((rc, len(os.listdir(self.keep))), (0, 1), out)

    def test_a_backup_that_reads_back_otherwise_erases_nothing(self):
        path, store = self.net(), backup.store_local

        def broken(data, folder, name):
            p = store(data, folder, name)
            with open(p, "wb") as fh:
                fh.write(data[:-3])
            return p
        with mock.patch.object(backup, "store_local", broken):
            rc, out = self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("does not hold what was written", out)
        with mock.patch.object(backup, "read_copy", side_effect=util.KiwiError("does not open")):
            self.assertEqual((self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")[0], self.gone), (1, []))

    # ---- the network as it is now ----
    def joined(self, there, pulled=0, pushed=None):
        """This copy belongs to a control node, which has these machines (a function: at each question)."""
        api = mock.Mock()
        api.call = lambda how, where: (200, {"hosts": [{"name": n} for n in (there() if callable(there) else there)]})
        for name, new in (("remote_of", lambda d: {"url": "https://control.x"}), ("pull_api", pulled if callable(pulled) else lambda d, n: pulled),
                          ("push_api", pushed or mock.Mock()), ("api_for", lambda d, *a, **k: (api, "key"))):
            p = mock.patch.object(controlsync, name, new)
            p.start()
            self.addCleanup(p.stop)
        for target, name, new in ((cli, "to_control_node", lambda d: False), (netdelete, "wait", lambda s: None)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_it_syncs_first_and_stops_where_it_cannot(self):
        def away(_d, _n):
            raise util.KiwiError("the control node does not answer")
        path = self.net()
        self.joined(["fig", "plum", "quince"], pulled=away)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("could not be synced, so nothing was erased: the control node does not answer", out)

    def test_a_machine_added_elsewhere_comes_with_the_sync(self):
        path = self.net()

        def pull(_d, _n):
            raw = util.read_text(path)
            util.write_text(path, raw.rstrip() + "\n  sorbet: {}\n")
            return 1
        self.joined(["fig", "plum", "quince", "sorbet"], pulled=pull)
        rc, out = self.cli(path, "--porcelain")
        self.assertEqual([r["host"] for r in json.loads(out)["rows"]], ["fig", "plum", "quince", "sorbet"], out)

    def test_a_failed_or_malformed_inventory_stops_the_erase(self):
        path = self.net()
        self.joined(["fig", "plum", "quince"])
        api = mock.Mock()
        hosts = [{"name": n} for n in ("fig", "plum", "quince")]
        for reply in ((200, {"hosts": {}}), (503, {"hosts": hosts})):
            api.call.return_value = reply
            with self.subTest(reply=reply), mock.patch.object(controlsync, "api_for", return_value=(api, "key")):
                rc, out = self.cli(path, "--no-backup", "--name", "orchard")
                self.assertEqual((rc, self.gone), (1, []), out)
                self.assertIn("did not say which machines", out)
                self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))

    def test_what_the_control_node_has_is_compared(self):
        path = self.net()
        self.joined(["fig", "plum", "quince", "sorbet"])
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("other machines than this copy (sorbet)", out)

    def test_a_list_of_the_control_node_that_is_some_seconds_behind_is_asked_again(self):
        path, seen = self.net(), {"gone": 0, "asked": 0}

        def there():            # (after each removal its list has the one removed for two more questions)
            if len(self.gone) != seen["gone"]:
                seen.update(gone=len(self.gone), asked=0)
            seen["asked"] += 1
            behind = self.gone[-1:] if seen["asked"] <= 2 else []
            return [n for n in ("fig", "plum", "quince") if n not in self.gone or n in behind]
        self.joined(there)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)

    def test_one_added_while_it_runs_keeps_its_master(self):
        path, more = self.net(), []
        self.joined(lambda: [n for n in ("fig", "plum", "quince") if n not in self.gone] + (["sorbet"] if self.gone else more))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("(sorbet)", out)

    def test_one_added_through_a_synced_folder_while_it_runs_is_seen_too(self):
        """No control node is there to ask: the network as it is now is in the folder."""
        path = self.net()

        def pull(_d, _n, _f):
            if self.gone and "sorbet" not in util.read_text(path):
                util.write_text(path, util.read_text(path).rstrip() + "\n  sorbet: {}\n")
            return 1
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), mock.patch.object(controlsync, "pull_dir", pull):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("Added while this ran, so the rest of the network stays: sorbet", out)
        self.assertNotIn("is deleted", out)

    def test_the_synced_folder_is_named_at_the_end(self):
        path = self.net()               # (it keeps the network encrypted, its secret store too: the lab, 25 Dec 2026)
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced/orchard"), mock.patch.object(controlsync, "pull_dir", lambda *a: 1):
            q = json.loads(self.cli(path, "--porcelain")[1])
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertIn("and its copy in the synced folder /synced/orchard", out)
        rows = {r["title"]: r["sub"] for p in ui.delete_progress(q, {}, ended="done")["parts"] for r in p.get("rows") or []}
        self.assertEqual(rows["Synced folder"], "/synced/orchard")

    def test_where_it_cannot_sync_again_the_last_ones_stay(self):
        path = self.net()

        def pull(_d, _n, _f):
            if self.gone:
                raise util.KiwiError("the folder is not there")
            return 1
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), mock.patch.object(controlsync, "pull_dir", pull):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("so the rest of the network stays: the folder is not there", out)

    def test_a_newer_copy_here_is_sent_first(self):
        path, pushed = self.net(), mock.Mock()
        self.joined(["fig", "plum", "quince"], pulled=lambda d, n: None, pushed=pushed)
        self.assertEqual(self.cli(path, "--dry-run")[0], 0)
        self.assertEqual(pushed.call_count, 1)

    def test_only_a_newer_copy_here_is_sent_to_the_synced_folder(self):
        path = self.net()
        with mock.patch.object(controlsync, "folder_of", return_value="/synced"), \
                mock.patch.object(controlsync, "pull_dir", side_effect=[1, None]), mock.patch.object(controlsync, "push_dir") as push:
            netdelete.sync(path)
            push.assert_not_called()
            netdelete.sync(path)
            push.assert_called_once_with(self.net_dir, "fleet.yaml", "/synced")

    def test_a_synced_folder_too(self):
        path = self.net()
        with mock.patch.object(controlsync, "folder_of", lambda d: "/synced"), \
                mock.patch.object(controlsync, "pull_dir", side_effect=util.KiwiError("the folder is not there")):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("the folder is not there", out)

    # ---- only what was shown, and nothing of it silently ----
    def between(self, name, do):
        """`do` happens once this machine is erased."""
        real = wipe.erase

        def erase(host, *a, **k):
            out = real(host, *a, **k)
            if host.name == name:
                do()
            return out
        p = mock.patch.object(wipe, "erase", erase)
        p.start()
        self.addCleanup(p.stop)

    def test_one_that_is_another_by_its_turn_is_left_and_the_others_go_on(self):
        path = self.net(("a", "b", "c", "d"))
        self.between("a", lambda: self.other.add("b"))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["a", "c"]), out)         # (d is the one the network stands on: it stays with b)
        self.assertIn("b is left as it is: another machine or other disks than shown", out)
        self.assertIn("--leave b", out)
        self.assertNotIn("is deleted", out)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")    # looked at again, and its name typed for what is there now
        self.assertEqual((rc, self.gone), (0, ["a", "c", "b", "d"]), out)

    def test_what_was_not_shown_is_not_given_up(self):
        path = self.net()
        self.between("fig", lambda: self.lost.update(plum=[{"what": "disk-mnt-films", "why": "x"}]))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig"]), out)
        self.assertIn("it has what was not shown: disk-mnt-films", out)

    def test_the_last_one_is_compared_too(self):
        path = self.net()
        self.between("plum", lambda: self.other.add("quince"))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["fig", "plum"]), out)
        self.assertIn("Not erased: quince (another machine", out)

    def test_each_one_is_erased_as_it_was_shown(self):
        path, calls, run = self.net(), [], wipe.run

        def told(fleet, ms, host, **k):         # (the erase compares the machine with that mark right before its keys go)
            calls.append((host.name, k.get("asked")))
            return run(fleet, ms, host, **k)
        with mock.patch.object(wipe, "run", told):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        shown = cli.fleet_state(cli.config.Fleet.load(path))["delete"]["shown"]
        self.assertEqual((rc, calls), (0, [(n, shown[n]["seen"]) for n in ("fig", "plum", "quince")]), out)

    def test_what_was_shown_is_written_down_with_the_name(self):
        path = self.net()
        self.stuck, self.lost["plum"] = "fig", [{"what": "disk-mnt-films", "why": "x"}]
        self.assertEqual(self.cli(path, "--no-backup", "--name", "orchar")[0], 1)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))
        self.assertEqual(self.cli(path, "--backup", self.keep, "--skip-key", "--name", "orchard")[0], 1)
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual(sorted(rec["shown"]), ["fig", "plum", "quince"])
        self.assertRegex(rec["shown"]["fig"]["seen"], "^[0-9a-f]{16}$")
        self.assertEqual(rec["shown"]["plum"]["lost"], ["disk-mnt-films"])
        self.assertEqual(rec["backup"], os.path.join(os.path.realpath(self.keep), os.listdir(self.keep)[0]))

    def test_no_remove_command_for_a_machine_changed_since_the_preview(self):
        path = self.net(("fig", "quince"))
        shown = json.loads(self.cli(path, "--porcelain")[1])["shown"]
        self.other.add("fig")
        with mock.patch.object(netdelete, "_command") as remove:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--shown", shown)
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("fig is left as it is", out)
        remove.assert_not_called()

    def test_a_machine_missing_from_the_windows_preview_is_left_with_its_master(self):
        path = self.net()
        shown = netdelete.read_shown(json.loads(self.cli(path, "--porcelain")[1])["shown"])
        del shown["fig"]
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--shown", netdelete.write_shown(shown))
        self.assertEqual((rc, self.gone), (1, ["plum"]), out)
        self.assertIn("fig (nobody was shown it)", out)
        self.assertEqual(set(cli.config.Fleet.load(path).hosts), {"fig", "quince"})

    def test_kiwi_server_gives_what_it_showed(self):
        path = self.net()
        rows = json.loads(self.cli(path, "--porcelain")[1])["rows"]
        shown = ",".join("+".join(["%s=%s" % (r["host"], r["seen"])] + [x["what"] for x in r["lost"]]) for r in rows)
        self.other.add("fig")           # between its window and this command
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--shown", shown)
        self.assertEqual((rc, self.gone), (1, ["plum"]), out)
        self.assertIn("fig is left as it is", out)
        for bad in ("fig", "fig=xyz", "=0123456789abcdef"):
            self.assertIn("--shown takes", self.cli(path, "--no-backup", "--name", "orchard", "--shown", bad)[1])
        self.assertEqual(self.gone, ["plum"])

    def test_the_losses_are_named_and_its_own_backups_once(self):
        path = self.net()
        q = {"can": "", "disks": [], "provider": [], "rented": False, "server": "", "answers": True, "seen": "0" * 16, "offsite": [], "outside": ["photos"], "apps": ["cloud", "photos"],
             "lost": [{"what": "backups-of-plum", "why": "Kept only here"}, {"what": "network-backup", "why": "x"}, {"what": "disk-mnt-films", "why": "/mnt/films: x"}]}
        host = mock.Mock(standby_of="", hostname="fig.example")
        self.assertEqual(netdelete.nowhere(host, q, {}), [{"what": "cloud", "why": "No backup outside the network"}, q["lost"][2]])
        self.assertEqual(netdelete.nowhere(host, q, {"fig.example": "plum"})[0]["why"], "In the offsite copy of plum, age not known")
        host.standby_of = "quince"
        self.assertEqual([x["what"] for x in netdelete.nowhere(host, q, {})], ["disk-mnt-films"])
        self.lost = {"fig": q["lost"], "plum": q["lost"]}
        rc, out = self.cli(path, "--dry-run")
        self.assertEqual((rc, out.count("lost for good: Data disk"), out.count(ui.DELETE_OWN)), (0, 2, 1), out)
        self.assertNotIn("backups-of", out)

    def test_backups_outside_need_the_networks_secrets(self):
        path = self.net()
        for apps, args, said in (([], ["--dry-run"], False), (["cloud"], ["--dry-run"], True), (["cloud"], ["--dry-run", "--backup", self.keep], False)):
            with mock.patch.object(wipe, "outside", lambda f, h, a, snaps, apps=apps: apps):
                self.assertEqual("only with this network's secrets" in self.cli(path, *args)[1], said)

    def test_which_apps_have_a_copy_outside(self):
        fleet, h = mock.Mock(hosts={"fig": 1}), mock.Mock(modules=["backup"])
        with mock.patch.object(wipe, "_places", lambda f, x: ["fig", "backup.elsewhere.example"]):
            snaps = {("fig", "cloud"): 60, ("backup.elsewhere.example", "photos"): 60, ("backup.elsewhere.example", "chat"): 9 * 86400,
                     ("backup.elsewhere.example", "paste"): None}
            self.assertEqual(wipe.outside(fleet, h, ["cloud", "photos", "chat", "paste"], snaps), ["photos"])
            self.assertEqual(wipe.outside(fleet, h, ["photos"], None), [])              # (it does not say: none)

    def test_a_control_node_of_another_release_is_named(self):
        """25 Dec 2026, the lab: its control node ran the release from before, whose answer has less in it, and the command ended in a traceback."""
        path = self.net()
        with mock.patch.object(cli, "erase_question", lambda *a, **k: {"can": "", "disks": [], "lost": [], "seen": "0" * 16}):
            rc, out = self.cli(path, "--dry-run")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("runs another release of Kiwi Server than this controller", out)

    def test_what_is_this_networks_alone_is_no_loss(self):
        q = {"apps": ["cloud", "control", "tang"], "outside": [], "lost": []}
        h = mock.Mock(standby_of=None, hostname="fig.orchard")
        self.assertEqual([x["what"] for x in netdelete.nowhere(h, q, {})], ["cloud"])

    # ---- Kiwi Server's window ----
    def test_each_machine_shows_the_disks_it_already_named(self):
        from kiwiserver import luks, uihtml
        path = self.net()
        self.down.add("fig")
        luks.note_data(cli.config.Fleet.load(path).hosts["fig"], ["44444444-dddd"])
        found = dict(FOUND, data=[{"dev": "/dev/sdb", "uuid": "2222", "at": "/mnt/files"}], copy=["/dev/sdc"])
        with mock.patch.object(self, "disks", return_value=found), mock.patch.object(wipe, "ask", wraps=self.asked) as ask:
            q = json.loads(self.cli(path, "--porcelain")[1])
            for count in (10, 11):
                rows = q["rows"] + [dict(q["rows"][1], host="tree%d" % i) for i in range(count - 3)]
                parts = ui.delete_place(dict(q, rows=rows))["parts"]
                machines = parts[0]["rows"]
                self.assertEqual(parts[-1]["fields"][-1]["name"], "typed")
                for machine, r in zip(machines, rows):
                    self.assertEqual(machine["title"], r["host"])
                    self.assertEqual(machine.get("expand"), [ui.disk_row(a, b) for a, b in ui.disk_rows(r)])
                    self.assertEqual(machine.get("open"), count <= 10)
                html = uihtml.group(parts[0], mock.Mock())
                self.assertEqual(html.count('<details class="adw-exp" open>'), count if count <= 10 else 0)
                self.assertIn("A copy of the data disk", html)
                if count > 10:
                    self.assertNotIn("/dev/sdc", str(parts[1:]))
            self.assertEqual(ask.call_count, 3)
            rc, out = self.cli(path, "--dry-run", "--leave", "fig")
            self.assertEqual(rc, 0, out)
            self.assertIn("fig does not answer", out)
            for title, sub in ui.disk_rows(q["rows"][1]):
                self.assertIn("%s: %s" % (title, sub), out)
            self.assertIn("/dev/sdc: A copy of the data disk", out)
            silent = dict(q["rows"][0], rented=True, server="rented", why="")
            preview = ui.delete_place(dict(q, rows=[silent]))["parts"][0]["rows"][0]
            self.assertIn("fig does not answer", preview["sub"])
            self.assertIn("fig: LUKS UUID 44444444-dddd", str(ui.delete_place(dict(q, rows=[silent]))))

    def test_a_partial_erase_names_the_disks_it_left_before_the_next_try(self):
        path = self.net()
        fleet = cli.config.Fleet.load(path)
        kept = [{"disk": "/mnt/files", "why": "still opens with its LUKS key"}]
        wipe.note(fleet, fleet.hosts["fig"], wipe.PART, kept=kept)
        self.down.add("fig")
        q = json.loads(self.cli(path, "--porcelain")[1])
        self.assertIn(ui.kept_rows(kept)[0], ui.delete_place(q)["parts"][0]["rows"][0]["expand"])
        self.assertIn("not erased: data disk /mnt/files", self.cli(path, "--dry-run")[1])

    def test_its_window_says_what_goes_and_waits_for_every_answer(self):
        path = self.net()
        self.lost = {"plum": [{"what": "disk-mnt-films", "why": "/mnt/films: x"}]}
        self.down.add("fig")
        q = json.loads(self.cli(path, "--porcelain")[1])
        parts = ui.delete_place(q)["parts"]
        groups = {p["title"]: [(r["title"], r["sub"]) for r in p["rows"]] for p in parts if p["kind"] == "group"}
        self.assertEqual(groups["Machines"], [("fig", "fig does not answer"), ("plum", "Its disk loses its LUKS keys"), ("quince", "Its disk loses its LUKS keys")])
        self.assertEqual(groups["Lost for good"], [("plum: Data disk", "/mnt/films: x")])
        form = next(p for p in parts if p["kind"] == "form")
        self.assertTrue(form["complete"])
        self.assertEqual([(f["name"], f["required"], f.get("value")) for f in form["fields"]], [("leave:fig", True, None), ("backup", True, None), ("typed", True, None)])
        self.assertEqual(q["shown"], netdelete.write_shown(netdelete.read_shown(q["shown"])))
        self.assertIsNone(q["began"])

    def test_it_hears_each_machine_and_goes_on_after_a_cut(self):
        path, said = self.net(), []
        self.stuck = "plum"
        with mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 1)
        self.assertEqual([x for x in said if x and x.startswith("erase-")], ["erase-begins:fig", "erase-done:fig", "erase-begins:plum"])
        q = json.loads(self.cli(path, "--porcelain")[1])        # (the app was closed; this is what it asks when it is opened again)
        self.assertIn("Deletion not finished", [p.get("title") for p in ui.delete_place(q)["parts"]])
        states = {r["title"]: r["sub"] for r in ui.delete_progress(q, {"plum": "begins"}, ended="stopped", said="x")["parts"][1]["rows"]}
        self.assertEqual(states, {"plum": "Not confirmed", "quince": "Not erased"})
        self.stuck = None
        self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 0)
        q = json.loads(self.cli(path, "--porcelain")[1])
        self.assertEqual([p.get("text") for p in ui.delete_place(q)["parts"]], ["This network is deleted. Its folder is still on this controller."])

    def test_a_failed_removal_after_an_erase_stops_the_rest(self):
        path = self.net()
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["fig"], wipe.ERASED)
        self.down.add("fig")
        with mock.patch.object(netdelete, "_command", return_value=1) as remove:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        remove.assert_called_once_with(["remove", path, "fig", "--yes"])
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("fig is erased, and could not be taken out", out)
        self.assertNotIn("fig", cli.fleet_state(fleet)["delete"]["removing"])

    def test_one_erased_before_a_cut_and_still_listed_is_taken_out(self):
        path = self.net()               # (the power went after fig said its keys are gone, before it was out of the fleet file)
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["fig"], wipe.ERASED)
        self.down.add("fig")
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, sorted(self.gone)), (0, ["plum", "quince"]), out)
        self.assertIn("fig: erased already", out)
        self.assertNotIn("fig", cli.config.Fleet.load(path).hosts)

    # ---- a data disk that keeps its keys (the owner's rule, after an outside review of 26 Dec 2026: what Kiwi says is true) ----
    def data_left(self, names):
        """Every machine has a data disk; the erase of these leaves its keys."""
        found = dict(FOUND, data=[{"dev": "/dev/sdb1", "uuid": "3333-44", "slots": 1, "at": "/mnt/data"}])

        def erase(host, tgt, f, mark, options=()):
            self.gone.append(host.name)
            return {"gone": ["1111-22"], "left": ["3333-44"] if host.name in names else [], "unsure": []}
        self.disks = lambda name: found
        for target, name, new in ((wipe, "look", lambda h, tgt, mark, was=None, options=(): found), (wipe, "erase", erase)):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)
        path = self.net()
        util.write_text(path, util.read_text(path).replace(": {}", ": {mounts: ['LABEL=data /mnt/data']}"))
        return path

    def test_a_data_disk_that_keeps_its_keys_is_named_at_the_end(self):
        path, said = self.data_left({"fig", "quince"}), []
        q = json.loads(self.cli(path, "--porcelain")[1])            # (what Kiwi Server's window shows before)
        with mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "plum", "quince"]), out)
        words = "Not erased: data disk /mnt/data (still opens with its LUKS key)"
        self.assertIn("the network orchard is deleted. fig: %s. quince: %s." % (words, words), out)
        self.assertIn("quince: " + words, out)
        self.assertNotIn("quince is erased", out)
        self.assertEqual([x for x in said if x and x.startswith("erase-") and not x.startswith("erase-begins")], ["erase-kept:fig", "erase-done:plum", "erase-kept:quince"])
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual({n: [d["disk"] for d in x] for n, x in rec["kept"].items()}, {"fig": ["/mnt/data"], "quince": ["/mnt/data"]})
        end = ui.delete_progress(q, {"fig": "done", "plum": "done", "quince": "done"}, ended="done", stayed=rec["kept"])     # (its end)
        rows = {r["title"]: r["sub"] for p in end["parts"] for r in p.get("rows") or []}
        self.assertEqual((rows["quince"], rows["plum"], rows["fig: /mnt/data"]), ("Erased, except a data disk", "Erased", "Still opens with its LUKS key"))
        again = ui.delete_place(json.loads(self.cli(path, "--porcelain")[1]))         # (opened again)
        self.assertEqual([r["title"] for p in again["parts"] for r in p.get("rows") or []], ["fig: /mnt/data", "quince: /mnt/data"])

    def test_a_deletion_that_goes_on_names_them_again(self):
        """The same review: a silent last machine erased before the cut was "erased already", with nothing of what stayed."""
        path = self.data_left({"fig", "quince"})
        with mock.patch.object(wipe, "erase", side_effect=[{"gone": ["1111-22"], "left": ["3333-44"], "unsure": []},
                                                           {"gone": ["1111-22"], "left": [], "unsure": []}, KeyboardInterrupt]):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 130)
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["quince"], wipe.ERASED, kept=[{"disk": "/mnt/data", "why": "still opens with its LUKS key"}])
        self.down.add("quince")
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertIn("quince: erased already\n::    not erased: data disk /mnt/data (still opens with its LUKS key)", out)
        self.assertIn("fig: Not erased: data disk /mnt/data", out[out.index("is deleted"):])      # (fig went in the run that was cut off)
        self.assertIn("quince: Not erased: data disk /mnt/data", out[out.index("is deleted"):])

    def test_a_network_backup_that_stays_is_named_after_a_cut_and_when_the_window_opens_again(self):
        """Review of #1275: the last one erased before a cut said its copy stays in the erase's record only. The run after it, the
        window opened again, its stopped end and its end once done left the row out."""
        path = self.net()
        with mock.patch.object(wipe, "erase", side_effect=[{"gone": ["1111-22"], "left": [], "unsure": []},
                                                           {"gone": ["1111-22"], "left": [], "unsure": []}, KeyboardInterrupt]):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 130)
        fleet = cli.config.Fleet.load(path)
        # (erased, cut before the deletion took it)
        wipe.note(fleet, fleet.hosts["quince"], wipe.ERASED, copy="stays", isos=["kiwi-quince-1.iso"])
        self.down.add("quince")
        q = json.loads(self.cli(path, "--porcelain")[1])
        stays, iso = ("quince", ui.DELETE_COPIES["stays"]), ("quince", ui.DELETE_ISO)

        def rows(place, title):
            return [(r["title"], r["sub"]) for p in place["parts"] if p.get("title") == title for r in p["rows"]]
        self.assertEqual([x for x in rows(ui.delete_place(q), "Not erased") if x in (stays, iso)], [stays, iso])
        q["began"]["isos"] = {"fig": ["kiwi-fig-1.iso"]}            # (one that went before, by the deletion's own record)
        self.assertIn(("fig", ui.DELETE_ISO), rows(ui.delete_place(q), "Not erased"))
        self.assertEqual(rows(ui.delete_progress(q, {}, ended="stopped"), "Left"), [stays, iso])
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertIn("quince: " + wipe.COPY_STAYS, out[out.index("is deleted"):])
        self.assertIn("quince: " + wipe.ISO_STAYS % "kiwi-quince-1.iso", out[out.index("is deleted"):])
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual((rec["copies"], rec["isos"]), ({"quince": "stays"}, {"quince": ["kiwi-quince-1.iso"]}))
        again = ui.delete_place({"name": "orchard", "began": rec})
        self.assertEqual(rows(again, "Left"), [stays, iso])
        del rec["copies"]
        self.assertEqual(rows(ui.delete_place({"name": "orchard", "began": rec}), "Left"), [iso])

    def test_a_deletion_not_finished_names_the_disks_of_the_ones_gone(self):
        """An outside review of the hardening, 26 Dec 2026: opened again after a cut, the window left out the ones removed before it, and
        Keep the rest took their record without a word."""
        path = self.data_left({"fig"})
        with mock.patch.object(wipe, "erase", side_effect=[{"gone": ["1111-22"], "left": ["3333-44"], "unsure": []}, KeyboardInterrupt]):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 1)      # (plum's removal was cut off)
        again = ui.delete_place(json.loads(self.cli(path, "--porcelain")[1]))
        self.assertIn("fig: /mnt/data", [r["title"] for p in again["parts"] if p.get("title") == "Not erased" for r in p["rows"]])
        rc, out = self.cli(path, "--keep-rest")
        self.assertEqual(rc, 0, out)
        self.assertIn("fig: Not erased: data disk /mnt/data (still opens with its LUKS key)", out)

    def test_one_erased_whole_by_a_later_run_is_not_named(self):
        """The same review: what a run that was cut off said of a machine stayed when the next run erased all of it."""
        path = self.net()
        words = [{"disk": "/mnt/data", "why": "still opens with its LUKS key"}]
        cli.change_state(cli.config.Fleet.load(path), lambda s: s.__setitem__("delete", {"at": 1, "kept": {"fig": words, "quince": words}}))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "plum", "quince"]), out)
        self.assertNotIn("Not erased", out)
        self.assertEqual(cli.fleet_state(cli.config.Fleet.load(path))["delete"].get("kept") or {}, {})

    def test_one_erased_and_silent_at_the_look_that_answers_by_its_turn_is_left(self):
        """The same review: it was taken out as erased, without an erase, and said to be erased."""
        path, said = self.net(), []
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["fig"], wipe.ERASED)
        self.down.add("fig")
        look = netdelete.look

        def then_up(*a, **k):
            seen = look(*a, **k)
            self.down.discard("fig")
            return seen
        with mock.patch.object(netdelete, "look", then_up), mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 1, out)
        self.assertIn("fig (it answers again since the look)", out)
        self.assertNotIn("erase-done:fig", said)
        self.assertIn("fig", cli.config.Fleet.load(path).hosts)

    def test_what_another_writer_put_meanwhile_stays(self):
        """The same review: the deletion's record was read before the state's lock, and written whole under it."""
        path, real, raced = self.net(), cli.change_state, []

        def racing(fleet, fn):
            probe = {}
            with contextlib.suppress(Exception):
                fn(probe)
            if "shown" in (probe.get("delete") or {}) and not raced:
                raced.append(1)
                real(fleet, lambda s: s.setdefault("delete", {}).setdefault("kept", {}).__setitem__(
                    "sorbet", [{"disk": "/mnt/data", "why": "still opens with its LUKS key"}]))
            return real(fleet, fn)
        with mock.patch.object(cli, "change_state", racing):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, raced), (0, [1]), out)
        self.assertIn("sorbet: Not erased: data disk /mnt/data", out)

    def test_a_second_run_at_once_is_refused_and_says_which_one_runs(self):
        """Backlog 516: nothing stopped two runs of one network at once (the command line and Kiwi Server's window, for one)."""
        import fcntl
        path, seen = self.net(), []
        folder = os.path.join(self.net_dir, "output", ".changes", "delete-network")
        os.makedirs(folder)
        fd = os.open(os.path.join(folder, ".kiwi-lock"), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(fd, json.dumps({"pid": 4242, "since": int(time.time()), "from": "window"}).encode())
        for words in (["--no-backup", "--name", "orchard"], ["--keep-rest"]):
            rc, out = self.cli(path, *words)
            self.assertEqual((rc, self.gone), (1, []), out)
            self.assertIn("Delete network of this network runs already on this controller (Kiwi Server's window, process 4242, since ", out)
        self.assertIn("rows", json.loads(self.cli(path, "--porcelain")[1]))         # (a look waits for none)
        fcntl.flock(fd, fcntl.LOCK_UN)
        look = netdelete.look

        def looked(*a, **k):            # (what the run that holds it says of itself)
            with open(os.path.join(folder, ".kiwi-lock")) as fh:
                seen.append(json.load(fh))
            return look(*a, **k)
        with mock.patch.object(netdelete, "look", looked):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, sorted(self.gone)), (0, ["fig", "plum", "quince"]), out)
        self.assertEqual((seen[0]["pid"], seen[0]["from"]), (os.getpid(), "line"))

    def test_a_removal_by_the_control_node_that_never_came_back_is_named_at_the_end(self):
        """Backlog 516: after the last master went, no sync brings it, and the end said nothing of it."""
        path, way, said = self.net(), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home")), []
        util.write_text(path, util.read_text(path).replace("fig: {}", "fig: {mounts: ['LABEL=data /mnt/data']}"))
        self.ending(way)
        self.joined(["fig", "plum", "quince"])
        fleet = cli.config.Fleet.load(path)
        cli.change_state(fleet, lambda s: s.__setitem__("delete", {"at": 1, "near": {"quince": [way[0], list(way[1])]}}))
        wipe.note(fleet, fleet.hosts["plum"], wipe.ERASED)          # (a run before was cut after the last master went)
        self.down |= {"plum", "quince"}

        def forward(fleet, action, hosts, part, at=""):         # (done there; what it changed never comes here)
            self.gone.append(hosts[0])
            return True
        with mock.patch.object(cli, "forward_to_control", forward), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: True), \
                mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "quince"]), out)
        end = out[out.index("is deleted"):]
        self.assertIn("The removal of fig by the control node did not come back here: it is still in this copy's fleet file.", end)
        self.assertIn("fig: Not erased: data disk /mnt/data (not known whether it is erased).", end)
        self.assertIn("erase-kept:fig", said)
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual(rec["kept"]["fig"], [{"disk": "/mnt/data", "why": wipe.UNKNOWN}])

    def test_one_whose_removal_failed_and_that_is_left_then_is_not_called_removed_by_the_control_node(self):
        """Review of #1268: its removal was on record before it ran, and stayed when it failed; a run after that left it out (--leave)
        and said at its end that its removal by the control node had not come back, and that it was erased."""
        path, said = self.net(), []

        def forward(fleet, action, hosts, part, at=""):
            if hosts == ["fig"]:
                sys.exit(1)             # (it failed there)
            return False
        with mock.patch.object(cli, "forward_to_control", forward):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("fig", (cli.fleet_state(cli.config.Fleet.load(path)).get("delete") or {}).get("removing") or {})
        cli.change_state(cli.config.Fleet.load(path), lambda s: s["delete"].setdefault("removing", {}).__setitem__("fig", {"before": None, "erase": True}))
        with mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):     # (and one left over by a cut, left out now)
            rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--leave", "fig")
        self.assertEqual(rc, 0, out)
        self.assertNotIn("did not come back", out)
        self.assertNotIn("erase-done:fig", said)
        self.assertNotIn("fig", cli.fleet_state(cli.config.Fleet.load(path))["delete"].get("kept") or {})

    def test_a_removal_that_did_not_come_back_keeps_every_disk_it_had(self):
        """Review of #1268: with a data disk in its settings, one known only from NAME.data was left out; and a local record of an erase
        before did not stand for the erase that the control node did then. A network backup on its boot partition is not known either."""
        from kiwiserver import luks
        path, way = self.net(), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))
        util.write_text(path, util.read_text(path).replace("fig: {}", "fig: {mounts: ['LABEL=data /mnt/data']}"))
        self.ending(way)
        self.joined(["fig", "plum", "quince"])
        fleet = cli.config.Fleet.load(path)
        luks.note_data(fleet.hosts["fig"], ["44444444-dddd"])
        cli.change_state(fleet, lambda s: s.__setitem__("delete", {"at": 1, "near": {"quince": [way[0], list(way[1])]}}))
        cli.change_state(fleet, lambda s: s.setdefault("copy", {}).setdefault("boot", {}).__setitem__("fig", {"at": 1, "name": "20261226T030000Z.age"}))
        wipe.note(fleet, fleet.hosts["plum"], wipe.ERASED)
        wipe.note(fleet, fleet.hosts["fig"], wipe.ERASED)           # (an erase here before, of a machine that answers again)
        self.down |= {"plum", "quince"}

        def forward(fleet, action, hosts, part, at=""):
            self.gone.append(hosts[0])
            return True
        with mock.patch.object(cli, "forward_to_control", forward), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: True):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual([d["disk"] for d in rec["kept"]["fig"]], ["/mnt/data", "LUKS UUID 44444444-dddd"])
        self.assertEqual(rec["copies"], {"fig": "unknown"})
        self.assertIn("fig: " + wipe.COPY_UNKNOWN, out[out.index("is deleted"):])

    def test_a_network_backup_that_stays_on_a_boot_partition_is_named_at_the_end(self):
        """Review of #1268: it was a warning of its own erase, and the end of Delete network said nothing of it."""
        path = self.net()
        fleet = cli.config.Fleet.load(path)
        cli.change_state(fleet, lambda s: s.setdefault("copy", {}).setdefault("boot", {}).update(
            {n: {"at": 1, "name": "20261226T030000Z.age"} for n in ("fig", "quince")}))

        def erase(host, tgt, found, mark, options=()):
            self.gone.append(host.name)
            return {"gone": ["1111-22"], "left": [], "unsure": [], "copy": "stays" if host.name in ("fig", "quince") else "none"}
        with mock.patch.object(wipe, "erase", erase):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        end = out[out.index("is deleted"):]
        self.assertIn("fig: " + wipe.COPY_STAYS, end)              # (removed by `remove`, through wipe.KEPT)
        self.assertIn("quince: " + wipe.COPY_STAYS, end)           # (the last one, erased here)
        self.assertNotIn("plum: ", end)

    def test_a_network_backup_that_stays_on_a_boot_partition_has_a_row_of_its_own_in_left(self):
        """Backlog 516: the end text named it, the window's group Left did not. Its machine still reads Erased: its disks were."""
        path = self.net()
        fleet = cli.config.Fleet.load(path)
        cli.change_state(fleet, lambda s: s.setdefault("copy", {}).setdefault("boot", {}).update(
            {n: {"at": 1, "name": "20261226T030000Z.age"} for n in ("fig", "quince")}))
        q = json.loads(self.cli(path, "--porcelain")[1])

        def erase(host, tgt, found, mark, options=()):
            self.gone.append(host.name)
            return {"gone": ["1111-22"], "left": [], "unsure": [], "copy": {"fig": "stays", "quince": "unsure"}.get(host.name, "gone")}
        with mock.patch.object(wipe, "erase", erase):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        rec = cli.fleet_state(cli.config.Fleet.load(path))["delete"]
        self.assertEqual(rec["copies"], {"fig": "stays", "quince": "unknown"})
        end = ui.delete_progress(q, {n: "done" for n in ("fig", "plum", "quince")}, ended="done", stayed=rec.get("kept"), copies=rec["copies"])
        groups = {p["title"]: p["rows"] for p in end["parts"] if p.get("kind") == "group"}
        self.assertEqual([(r["title"], r["sub"]) for r in groups["Machines"]], [(n, "Erased") for n in ("fig", "plum", "quince")])
        left = [(r["title"], r["sub"], r.get("info")) for r in groups["Left"]]
        self.assertIn(("fig", "Network backup stays on its boot partition", ui.DELETE_COPIES_INFO["stays"]), left)
        self.assertIn(("quince", "Network backup: not known whether deleted", ui.DELETE_COPIES_INFO["unknown"]), left)
        for info in ui.DELETE_COPIES_INFO.values():         # (where backup.py puts it)
            self.assertIn(" %s/%s. " % (backup.BOOT, backup.BOOT_FOLDER), info)
        self.assertNotIn("plum", [r[0] for r in left])
        before = next(p for p in ui.delete_progress(q, {}, ended="done", stayed=rec.get("kept"))["parts"] if p.get("title") == "Left")
        self.assertNotIn("fig", [r["title"] for r in before["rows"]])          # (without the record: as it was)

    def test_an_iso_that_stays_at_the_provider_has_a_row_of_its_own_in_left(self):
        """Backlog 649: the end text named it, the window's group Left did not. Stopped or done, one row for each ISO."""
        q = json.loads(self.cli(self.net(), "--porcelain")[1])
        isos = {"quince": ["kiwi-quince-1766000000-0123456789abcdef.iso", "kiwi-quince-1.iso"], "fig": []}
        for ended in ("done", "stopped"):
            end = ui.delete_progress(q, {"quince": "done"}, ended=ended, isos=isos)
            left = [(r["title"], r["sub"], r.get("info")) for p in end["parts"] if p.get("title") == "Left" for r in p["rows"]]
            self.assertEqual([r for r in left if r[1] == ui.DELETE_ISO],
                             [("quince", ui.DELETE_ISO, "Not deleted: %s. Delete it there." % k) for k in isos["quince"]])
        self.assertNotIn("quince", [r["title"] for p in ui.delete_progress(q, {}, ended="stopped")["parts"] if p.get("title") == "Left" for r in p["rows"]])

    def test_a_silent_machine_s_data_disk_known_from_its_record_is_shown_before_the_erase(self):
        """Backlog 516: a data disk known only from NAME.data of a machine that does not answer had no row before the erase."""
        from kiwiserver import luks
        path = self.net()
        luks.note_data(cli.config.Fleet.load(path).hosts["fig"], ["44444444-dddd"])
        self.down.add("fig")
        q = json.loads(self.cli(path, "--porcelain")[1])
        place = ui.delete_place(q)
        rows = [(r["title"], r["sub"]) for p in place["parts"] if p.get("title") == "Not erased" for r in p["rows"]]
        self.assertEqual(rows, [("fig: LUKS UUID 44444444-dddd", "Not known: fig does not answer")])
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 1, out)
        self.assertIn("LUKS UUID 44444444-dddd: Not known: fig does not answer", out)
        self.assertEqual(self.gone, [])

    def test_a_note_written_again_in_the_same_second_is_this_removals(self):
        """Review of #1268: the power went after Remove noted the data disk its erase left, before the machine was out of the file. The run
        after it removed it again, noted the same disk in the same second, and that note was taken for the one before: the disk went
        unnamed."""
        path = self.data_left({"fig"})
        real, cut = cli.off_every_vpn, []

        def power_cut(fleet, roles, ms, h, args):
            if h.name == "fig" and not cut:
                cut.append(1)
                raise KeyboardInterrupt
            return real(fleet, roles, ms, h, args)
        frozen = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith("__")})
        frozen.time = lambda: 1766750000.25          # (cli's clock alone: one second for both runs)
        with mock.patch.object(cli, "off_every_vpn", power_cut), mock.patch.object(cli, "time", frozen):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
            self.assertEqual((rc, cut), (1, [1]), out)
            self.assertIn("fig is erased, and could not be taken out of the network: the same command goes on from here", out)
            self.down.add("fig")
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual(rc, 0, out)
        self.assertIn("fig: Not erased: data disk /mnt/data (still opens with its LUKS key).", out[out.index("is deleted"):])

    def test_keep_the_rest_as_a_look_changes_nothing(self):
        """Review of #1268: --keep-rest with --dry-run (or --porcelain) took no lock and did it all the same."""
        path = self.net()
        rec = {"at": 1, "kept": {"fig": [{"disk": "/mnt/data", "why": wipe.UNKNOWN}]}}
        cli.change_state(cli.config.Fleet.load(path), lambda s: s.__setitem__("delete", rec))
        told = []
        with mock.patch.object(cli, "state_told", lambda f: told.append(1)):
            for look in ("--dry-run", "--porcelain"):
                rc, out = self.cli(path, "--keep-rest", look)
                self.assertEqual(rc, 0, out)
                self.assertIn("Nothing done", out)
        self.assertEqual((cli.fleet_state(cli.config.Fleet.load(path))["delete"], told), (rec, []))

    def test_the_lock_names_no_run_that_is_over_and_makes_no_folder_for_a_typo(self):
        """Review of #1268: the lock file kept the run before (a contender in the moment between its lock and its write named that one),
        and a fleet file that is not there got a folder of output next to it."""
        path = self.net()
        self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 0)
        with open(os.path.join(self.net_dir, "output", ".changes", "delete-network", ".kiwi-lock")) as f:
            self.assertEqual(f.read(), "")
        typo = os.path.join(self.tmp, "elsewhere", "fleet.yml")
        os.makedirs(os.path.dirname(typo))
        self.assertEqual(self.cli(typo, "--no-backup", "--name", "orchard")[0], 1)
        self.assertEqual(os.listdir(os.path.dirname(typo)), [])
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        os.close(w)
        for said in (b"", b"{", json.dumps({"pid": 1, "since": 10 ** 20, "from": "line"}).encode()):
            with tempfile.TemporaryFile() as f:
                f.write(said)
                f.flush()
                self.assertEqual(netdelete._holder(f.fileno()), "")
        self.assertEqual(netdelete._holder(r), "")          # (one that cannot be read)

    def forwarded(self, path, back=True):
        """Its removals are the control node's jobs: erased there, fig's data disk kept its keys, and the control node's clock is 5 s
        behind this one's. `back`: what a job changed comes here with it; else with the next sync."""
        import yaml
        pending = []

        def bring(*_a):
            for n in pending:
                fleet = cli.config.Fleet.load(path)
                cli.change_state(fleet, lambda s, n=n: s.setdefault(wipe.KEPT, {}).__setitem__(n, {"at": int(time.time()) - 5, "disks": [
                    {"disk": "/mnt/data", "why": "still opens with its LUKS key"}]}) if n == "fig" else None)
                raw = yaml.safe_load(util.read_text(path))
                raw["hosts"].pop(n)
                util.write_text(path, yaml.safe_dump(raw, sort_keys=False))
            pending.clear()
            return 1

        def forward(fleet, action, hosts, part, at=""):
            self.gone.append(hosts[0])
            pending.append(hosts[0])
            if back:
                bring()
            return True
        p = mock.patch.object(cli, "forward_to_control", forward)
        p.start()
        self.addCleanup(p.stop)
        if not back:
            self.joined(lambda: [n for n in ("fig", "plum", "quince") if n not in self.gone], pulled=bring)

    def through_the_control_node(self, back):
        said = []
        path = self.data_left(set())
        self.forwarded(path, back)
        with mock.patch.object(util, "tell", lambda name, kind="note": said.append(name)):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)
        self.assertIn("fig: Not erased: data disk /mnt/data (still opens with its LUKS key).", out[out.index("is deleted"):])
        told = [x for x in said if x and x.startswith("erase-") and not x.startswith("erase-begins")]
        self.assertEqual(sorted(told), ["erase-done:plum", "erase-done:quince", "erase-kept:fig"])

    def test_through_the_control_node_its_record_is_taken_whatever_the_clocks_say(self):
        """The same review: what the control node's removal wrote was taken only when its clock was not behind this one's."""
        self.through_the_control_node(back=True)

    def test_through_the_control_node_its_record_is_taken_when_it_comes_back(self):
        """The same review: what the control node's removal wrote did not come back with its job, and was not taken from a later sync."""
        self.through_the_control_node(back=False)

    def test_a_cut_after_the_last_master_keeps_the_way_to_the_control_node(self):
        """The same review: the record of a run that goes on was written anew, and the way kept from before was in it only once found again."""
        path, way = self.net(("plum", "quince")), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))
        self.ending(way)
        self.joined(["plum", "quince"])
        fleet = cli.config.Fleet.load(path)
        cli.change_state(fleet, lambda s: s.__setitem__("delete", {"at": 1, "near": {"quince": [way[0], list(way[1])]}}))
        wipe.note(fleet, fleet.hosts["plum"], wipe.ERASED)
        self.down |= {"plum", "quince"}
        asked, calls = netdelete._asked, []

        def cut(*a, **k):           # (the second question of the control node is after the record is written: the power goes there)
            calls.append(1)
            if len(calls) > 1:
                raise KeyboardInterrupt
            return asked(*a, **k)
        with mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: True), mock.patch.object(netdelete, "_asked", cut):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 130)
        self.assertEqual((len(calls), cli.fleet_state(fleet)["delete"]["near"]), (2, {"quince": [way[0], list(way[1])]}))

    def test_after_a_cut_the_rest_can_be_kept(self):
        path = self.net()
        self.assertIn("no deletion of this network is under way", self.cli(path, "--keep-rest")[1])
        self.stuck = "plum"
        self.cli(path, "--no-backup", "--name", "orchard")
        rc, out = self.cli(path, "--keep-rest")
        self.assertEqual((rc, self.gone), (0, ["fig"]), out)
        self.assertIn("the rest of the network stays: plum, quince", out)
        self.assertNotIn("delete", cli.fleet_state(cli.config.Fleet.load(path)))

    def test_with_a_control_node_one_that_fails_there_is_left_and_the_others_go_on(self):
        """A review, 25 Dec 2026: a removal that failed as the control node's job ended this command too (sys.exit)."""
        path = self.net()

        def forward(fleet, action, hosts, part, at=""):
            if hosts == ["fig"]:
                self.other.add("fig")           # (it has another disk by now: the control node's look said so)
                sys.exit(1)
            return False
        with mock.patch.object(cli, "forward_to_control", forward):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, ["plum"]), out)
        self.assertIn("Not erased: fig (another machine or other disks than shown", out)

    def test_after_the_last_master_is_erased_it_is_not_synced_and_the_kept_way_is_taken(self):
        """A review, 25 Dec 2026: cut after the last master went, the same command synced (without the VPN that fails, and it said
        "nothing was erased"), and a control node with a DHCP address was not found again."""
        path, way = self.net(("plum", "quince")), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))
        self.ending(way)
        self.joined(["plum", "quince"])
        def run(fleet, ms, host, **k):
            if host.name == "quince":
                raise util.KiwiError("cut off")
            return []
        with mock.patch.object(wipe, "run", run):
            self.assertEqual(self.cli(path, "--no-backup", "--name", "orchard")[0], 1)
        fleet = cli.config.Fleet.load(path)
        self.assertEqual(cli.fleet_state(fleet)["delete"]["near"], {"quince": [way[0], list(way[1])]})
        wipe.note(fleet, fleet.hosts["plum"], wipe.ERASED)
        self.down |= {"plum", "quince"}             # (silent over the VPN; its LAN address is the one kept)
        pulled = mock.Mock(side_effect=util.KiwiError("the control node does not answer"))
        wipe.note(fleet, fleet.hosts["quince"], wipe.SENT)
        with mock.patch.object(controlsync, "pull_api", pulled), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: False):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []), out)         # (silent there too: what it is, told to erase, is said. The lab, 25 Dec 2026)
        self.assertIn("quince was told to erase its disks", out)
        wipe.forget(fleet, "quince")
        with mock.patch.object(controlsync, "pull_api", pulled), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: True):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone, self.ways[-1], pulled.call_count), (0, ["quince"], way, 0), out)
        self.assertIn("the last master is erased: nothing joins the network any more", out)

    def test_after_a_cut_the_rest_that_stays_is_told_and_the_unconfirmed_are_named(self):
        path = self.net()
        self.stuck = "plum"
        self.cli(path, "--no-backup", "--name", "orchard")
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["plum"], wipe.SENT)
        with mock.patch.object(cli, "state_told") as told:
            rc, out = self.cli(path, "--keep-rest")
        self.assertEqual((rc, told.call_count), (0, 1), out)
        self.assertIn("plum was told to erase its disks and did not confirm it: Remove and erase it again", out)

    # ---- what is said before, and what is given up ----
    def test_the_disks_and_the_desktops_are_named(self):
        path = self.net()
        util.write_text(path, util.read_text(path) + "clients:\n  desk: {unlock: {rings: [home]}}\n  lap: {}\n")
        rc, out = self.cli(path, "--dry-run")
        self.assertEqual(rc, 0, out)
        self.assertIn("/dev/vda4: System: its LUKS keys go", out)
        self.assertIn("their LUKS password alone: desk. Note each one first", out)

    def test_a_backup_server_that_went_before_does_not_stop_the_next(self):
        path = self.net()
        late = [{"what": "backups-of-quince", "why": "fig is gone"}, {"what": "network-backup", "why": "x"}]
        with mock.patch.object(wipe, "only_here", lambda f, r, m, name, seen, state=None: late if name == "plum" and self.gone else []):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)

    def test_a_silent_rented_server_that_is_not_surely_it_stops_it_before_the_first(self):
        path = self.net()
        self.down.add("plum")
        with mock.patch.object(wipe, "ask", lambda *a, **k: dict(self.asked(*a, **k), why_not="the server v2202 at the provider does not have the address 203.0.113.9 of plum")):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertIn("plum does not answer", out)

    def test_a_dry_run_and_the_apps_question_touch_nothing(self):
        path = self.net()
        self.assertEqual(self.cli(path, "--dry-run")[0], 0)
        rc, out = self.cli(path, "--porcelain")
        self.assertEqual([r["host"] for r in json.loads(out)["rows"]], ["fig", "plum", "quince"])
        self.assertEqual(self.gone, [])

    def test_never_from_the_control_node(self):
        path = self.net()
        with mock.patch.dict(os.environ, {"KIWI_CONTROL_HOST": "quince"}):
            self.assertIn("from a controller", self.cli(path, "--no-backup", "--name", "orchard")[1])

    def test_nodes_then_masters_then_the_last_master_and_the_control_node(self):
        def host(name, role, modules=()):
            h = mock.Mock(role=role, modules=list(modules), role_settings_raw={}, standby_of="")
            h.name = name
            return h
        hosts = [host("home", "node", ["control"]), host("gate-a", "master"), host("store", "node", ["backup-server"]), host("fig", "node"), host("gate-b", "master"),
                 host("spare", "master")]
        hosts[-1].standby_of = "gate-b"         # (it is in the block of that one, which waits for it)
        roles = {"master": mock.Mock(node_type="master"), "node": mock.Mock(node_type="node")}
        first, end = netdelete.order(mock.Mock(hosts={h.name: h for h in hosts}), roles)
        self.assertEqual(([h.name for h in first], [h.name for h in end]), (["fig", "store", "spare", "gate-b"], ["gate-a", "home"]))

    def ending(self, way):
        """fig goes first, then plum as the last master, then quince as the control node, reached without the VPN by `way`."""
        never = wipe.never
        for target, name, new in ((wipe, "never", lambda h: "control" if h.name == "quince" else never(h)), (netdelete, "near", lambda h, tgt: way), (netdelete, "reach", lambda h, tgt, tries=3, options=(): (way, "" if way else "10.0.0.7 has no SSH answer")),
                                  (netdelete, "order", lambda f, r: ([f.hosts["fig"]] if "fig" in f.hosts else [], [f.hosts["plum"], f.hosts["quince"]]))):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def test_the_command_erases_in_that_order_the_control_node_by_its_lan(self):
        path = self.net()
        self.ending(("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home")))
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (0, ["fig", "plum", "quince"]), out)
        self.assertEqual(self.ways, [("core@fig", ()), ("core@plum", ()), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))])

    def test_a_control_node_cut_off_in_its_erase_does_not_hold_up_the_end(self):
        """The lab, 25 Dec 2026: its power went after its keys were gone, before it said so. The same command tried to sync with it."""
        path = self.net(("plum", "quince"))
        self.ending(("core@192.168.2.77", ()))
        self.joined(["plum", "quince"], pulled=mock.Mock(side_effect=util.KiwiError("the control node does not answer")))
        fleet = cli.config.Fleet.load(path)
        wipe.note(fleet, fleet.hosts["plum"], wipe.ERASED)
        wipe.note(fleet, fleet.hosts["quince"], wipe.SENT)
        self.down |= {"plum", "quince"}
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []), out)
        self.assertNotIn("could not be synced", out)
        self.assertIn("quince was told to erase its disks", out)
        self.assertIn("--leave quince", out)
        q = json.loads(self.cli(path, "--porcelain")[1])            # Kiwi Server's window says the same
        form = next(p for p in ui.delete_place(q)["parts"] if p.get("kind") == "form")
        self.assertEqual([f["hint"] for f in form["fields"] if f["name"] == "leave:quince"], ["Its erase is not confirmed"])
        rows = {r["title"]: r["sub"] for p in ui.delete_progress(q, {}, leave=["quince"], ended="done")["parts"] for r in p.get("rows") or []}
        self.assertEqual(rows["quince"], "Not confirmed")
        rc, out = self.cli(path, "--no-backup", "--name", "orchard", "--leave", "quince")
        self.assertEqual((rc, self.gone), (0, []), out)
        self.assertIn("the network orchard is deleted. The erase of quince is not confirmed", out)
        self.assertNotIn("without quince", out)
        self.assertIn("quince: left, its erase not confirmed", out)

    def test_a_control_node_away_for_a_moment_after_the_last_master_is_asked_again(self):
        """The lab, 25 Dec 2026: right after the last master went, the control node's LAN address timed out once; nothing was sent to it."""
        path, look, tries = self.net(), wipe.look, []
        self.ending(("core@192.168.2.77", ()))

        def away(h, tgt, mark, was=None, options=()):
            if h.name == "quince" and len(tries) < 2:
                tries.append(1)
                raise util.KiwiError("core@192.168.2.77: ssh: connect to host 192.168.2.77 port 22: Connection timed out")
            return look(h, tgt, mark, was, options)
        with mock.patch.object(wipe, "look", away), mock.patch.object(netdelete, "wait") as slept:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone, slept.call_count), (0, ["fig", "plum", "quince"], 2), out)

    def test_a_control_node_whose_connection_never_opened_is_asked_again(self):
        """The lab, 25 Dec 2026: noted as told before the SSH opened, the control node was not asked again, and the run said "not confirmed"."""
        path, erase, tries = self.net(), wipe.erase, []
        self.ending(("core@192.168.2.77", ()))

        def away(host, tgt, found, mark, options=()):
            if host.name == "quince" and not tries:
                tries.append(1)
                e = util.KiwiError("core@192.168.2.77: ssh: connect to host 192.168.2.77 port 22: Connection timed out")
                e.unopened = True
                raise e
            return erase(host, tgt, found, mark, options)
        with mock.patch.object(wipe, "erase", away), mock.patch.object(netdelete, "wait") as slept:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone, slept.call_count), (0, ["fig", "plum", "quince"], 1), out)
        self.assertNotIn("not confirmed", out)

    def test_no_retry_after_the_final_machine_was_told_to_erase(self):
        path = self.net(("fig",))

        def lost(host, *a, **k):
            raise util.KiwiError("connection lost after sending the erase")
        with mock.patch.object(wipe, "erase", side_effect=lost) as erase, mock.patch.object(netdelete, "wait") as slept:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, erase.call_count, slept.call_count), (1, 1, 0), out)
        fleet = cli.config.Fleet.load(path)
        self.assertEqual(wipe.record(wipe.fleet_state(fleet), fleet.hosts["fig"])["step"], wipe.SENT)

    def test_what_failed_after_the_erase_was_sent_is_not_asked_again(self):
        path, self.stuck = self.net(), "quince"
        self.ending(("core@192.168.2.77", ()))
        with mock.patch.object(netdelete, "wait") as slept:
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone, slept.call_count), (1, ["fig", "plum"], 0), out)

    def test_a_control_node_only_on_the_vpn_stops_it(self):
        path = self.net()
        self.ending(None)
        rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone), (1, []))
        self.assertIn("only over the VPN, and the last master goes before it. Be in its LAN (10.0.0.7 has no SSH answer)", out)

    # ---- where the control node is reached without the VPN ----
    def way(self, address="192.168.2.77", route="{a} dev enp3s0 src 192.168.2.10 uid 1000", tunnel=False, known=("quince.home",), port=22, dhcp=True, ssh=True, why=False,
            bare=False, login=True, tgt="core@10.8.0.2", calls=None):
        h = mock.Mock(cfg={"network": {"dhcp": dhcp}}, role_settings_raw={}, admin={"user": "core", "ssh_port": port}, standby_of="", hostname="quince.home")
        h.fleet.mesh_of, h.fleet.masters = lambda m: "10.8.0.0/16", lambda: [1]
        said, calls = mock.Mock(stdout=route.format(a=address)), [] if calls is None else calls

        def run(t, script, *a, **k):
            calls.append((t, script, k))
            if script == "true" and not login:
                raise util.KiwiError("%s: Host key verification failed." % t)
            return ("10.8.0.2\n%s\n" % address).encode()
        on_record = lambda a, p=22: (a if p == 22 or bare else "[%s]:%d" % (a, p)) if a in known else ""       # noqa: E731
        with mock.patch.object(remote, "run", run), mock.patch.object(remote, "addresses", lambda x: ["quince.home", "10.8.0.2"]), \
                mock.patch.object(remote, "recorded_as", on_record), mock.patch.object(remote, "speaks_ssh", lambda a, p=22, timeout=4: ssh), \
                mock.patch.object(netdelete.subprocess, "run", lambda *a, **k: said), mock.patch.object(netdelete.os.path, "exists", lambda p: tunnel), \
                mock.patch.object(util, "read_text", lambda p: "INTERFACE=enp3s0\n"):
            return netdelete._reach(h, tgt)[1 if why else 0]        # (once: reach asks again after some seconds)

    def test_a_dhcp_control_node_in_this_lan_is_found(self):
        self.assertEqual(self.way(), ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home")))
        self.assertEqual(self.way(port=2222), ("ssh://core@192.168.2.77:2222", ("-o", "HostKeyAlias=[quince.home]:2222")))

    def test_the_alias_is_the_name_its_key_is_on_record_under_and_the_way_is_logged_in_once(self):
        """A review, 25 Dec 2026, tried with OpenSSH 10.6: HostKeyAlias is looked for as it is written, so "[a]:2222" does not
        find a key on record for "a". And a way was only knocked at (an SSH greeting) before the last master went."""
        self.assertEqual(self.way(port=2222, bare=True), ("ssh://core@192.168.2.77:2222", ("-o", "HostKeyAlias=quince.home")))
        calls = []
        self.assertIsNone(self.way(login=False, calls=calls))
        self.assertEqual([(t, s, k["strict"]) for t, s, k in calls], [("core@10.8.0.2", netdelete._LANS, True), ("core@192.168.2.77", "true", True)])
        self.assertEqual(calls[1][2]["options"], ("-o", "HostKeyAlias=quince.home"))
        self.assertEqual(self.way(login=False, why=True), "192.168.2.77: core@192.168.2.77: Host key verification failed.")

    def test_a_control_node_that_does_not_answer_is_said_and_nothing_is_run_at_none(self):
        calls = []
        self.assertIsNone(self.way(tgt=None, address="10.8.0.3", calls=calls))
        self.assertEqual(calls, [])
        self.assertEqual(self.way(tgt=None, address="10.8.0.3", why=True), "it did not say its addresses (it does not answer)")

    def test_the_way_that_was_checked_is_the_one_that_is_used(self):
        """A review, 25 Dec 2026: the way was worked out a second time after the check; when that one found none, the last
        master went all the same, and the control node was then out of reach."""
        path, found = self.net(), [("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))]
        self.ending(None)
        with mock.patch.object(netdelete, "reach", lambda h, tgt, tries=3, options=(): (found.pop(0), "") if found else (None, "flapped")):
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
            self.assertEqual((rc, self.gone), (1, ["fig"]), out)        # (the second look, right before the last ones, found none: they stay)
            self.assertIn("Not erased: quince", out)
            found[:] = [("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))] * 2
            rc, out = self.cli(path, "--no-backup", "--name", "orchard")
        self.assertEqual((rc, self.gone[-2:], self.ways[-1]), (0, ["plum", "quince"], ("core@192.168.2.77", ("-o", "HostKeyAlias=quince.home"))), out)

    def test_a_way_that_goes_through_the_vpn_is_none(self):
        self.assertIsNone(self.way(tunnel=True))                                                       # its interface is a tunnel
        self.assertIsNone(self.way(route="{a} via 192.168.7.1 dev enp3s0 src 192.168.7.10 uid 1000"))   # another LAN: through a gateway
        self.assertIsNone(self.way(address="10.8.0.2"))
        self.assertIsNone(self.way(known=()))                                                           # no host key to check it by
        self.assertIsNotNone(self.way(address="203.0.113.9", route="{a} via 192.168.7.1 dev enp3s0 src 192.168.7.10 uid 1000"))

    def test_a_control_node_away_for_some_seconds_is_asked_again(self):
        answers = [None, None, ("core@192.168.2.77", ())]
        with mock.patch.object(netdelete, "_reach", lambda h, t, o=(): (answers.pop(0), "x")), mock.patch.object(netdelete, "wait") as slept:
            self.assertEqual(netdelete.reach(None, "core@x"), (("core@192.168.2.77", ()), "x"))
        self.assertEqual(slept.call_count, 2)
        with mock.patch.object(netdelete, "_reach", lambda h, t, o=(): (None, netdelete.NO_KEY)), mock.patch.object(netdelete, "wait") as slept:
            self.assertEqual(netdelete.reach(None, "core@x")[0], None)
        self.assertEqual(slept.call_count, 0)                   # (that does not come by itself)

    def test_where_it_is_not_found_it_says_why(self):
        self.assertEqual(self.way(tunnel=True, why=True), "192.168.2.77 only through a gateway or a tunnel")
        self.assertEqual(self.way(ssh=False, why=True), "192.168.2.77 has no SSH answer")
        self.assertEqual(self.way(known=(), why=True), "no host key of it is on record")


@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestTheNetworkBackup(StoreBase):
    """What the network backup is checked for before the first machine goes, with a real secret store (the outside review, 25 Dec
    2026: it was only read back, never checked for whom it is encrypted or whether it is signed)."""
    def setUp(self):
        super().setUp()
        self.recovery = self.init()
        d = tempfile.TemporaryDirectory()           # (beside the network's folder, not in it)
        self.addCleanup(d.cleanup)
        self.keep = d.name
        for target, name, new in ((netdelete, "_mount_of", lambda p: ("ext4", "/dev/vda4")), (netdelete, "_synced", lambda d: "")):
            p = mock.patch.object(target, name, new)
            p.start()
            self.addCleanup(p.stop)

    def network(self):
        return cli.config.Fleet.load(self.f.path)

    def kept(self):
        path = netdelete.keep_backup(self.network(), self.keep)
        with open(path, "rb") as fh:
            return fh.read()

    def test_the_recovery_key_opens_it(self):
        name, plain, _st = backup.open_copy(self.kept(), self.recovery)
        self.assertEqual(name, os.path.basename(self.f.path))
        self.assertIn(name, plain)

    def test_the_recovery_key_opens_the_kept_file_and_nothing_of_it_reaches_a_disk(self):
        path = netdelete.keep_backup(self.network(), self.keep)
        run = tempfile.TemporaryDirectory()
        self.addCleanup(run.cleanup)
        typed = " ".join(self.recovery.lower()[i:i + 20] for i in range(0, len(self.recovery), 20))     # (pasted in pieces, small letters)
        self.assertTrue(netdelete.is_the_key(self.f.path, netdelete._clean(typed)))
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": run.name}):
            netdelete.open_kept(path, netdelete._clean(typed))
        self.assertEqual(os.listdir(run.name), [])          # (what age read was staged there, and is gone)
        for top in (self.keep, os.path.dirname(self.f.path)):
            for d, _s, files in os.walk(top):
                for x in files:
                    with open(os.path.join(d, x), "rb") as fh:
                        self.assertNotIn(self.recovery.encode(), fh.read(), x)

    def test_another_key_does_not_open_it(self):
        from kiwiserver import store
        path = netdelete.keep_backup(self.network(), self.keep)
        other = store.keygen(store.is_pq(self.recovery))[0]
        for key in (other, "", "not a key"):
            with self.subTest(key=key[:12]):
                self.assertFalse(netdelete.is_the_key(self.f.path, key))
                with self.assertRaises(netdelete.NotTheKey):
                    netdelete.open_kept(path, key)

    def test_a_store_file_older_than_its_list_is_encrypted_anew(self):
        """secrets.age as it was saved last, for other keys than the list names now: the sync saw no change in the open store."""
        from kiwiserver import store
        st = store.Store.for_fleet(self.f.path)
        other = store.keygen(False)
        util.write_bytes(st.file, store.encrypt_to(other[1], b"not this network's"), 0o600)
        st._remember_file(util.sha256_file(st.file))
        backup.open_copy(self.kept(), self.recovery)

    def test_a_store_without_a_recovery_recipient_is_refused_before_the_prompt(self):
        from kiwiserver import store
        st = store.Store.for_fleet(self.f.path)
        util.write_text(st.recipients, util.read_text(st.recipients).replace("# recovery", "# another controller"))
        with self.assertRaisesRegex(util.KiwiError, "names no recovery key"):
            netdelete.is_the_key(self.f.path, "")

    def test_a_signed_backup_for_another_recovery_key_is_removed(self):
        from kiwiserver import store
        other = store.keygen(store.is_pq(self.recovery))[1]
        pack = backup.pack

        def another(name, files, *a, **k):
            files[store.RECIPIENTS] = ("# recovery\n%s\n" % other).encode()
            return pack(name, files, *a, **k)
        with mock.patch.object(backup, "pack", another), self.assertRaisesRegex(util.KiwiError, "not encrypted for this network"):
            netdelete.keep_backup(self.network(), self.keep)
        self.assertEqual(os.listdir(self.keep), [])

    def test_without_a_recovery_key_on_the_list_or_a_signing_key_nothing_is_kept(self):
        from kiwiserver import store
        st, fleet = store.Store.for_fleet(self.f.path), self.network()
        copy_key = fleet.resolve_path("secrets/" + store.COPY_KEY)
        os.remove(copy_key)
        with self.assertRaisesRegex(util.KiwiError, "no signing key"):
            netdelete.keep_backup(fleet, self.keep)
        util.write_text(copy_key, "\n")
        with self.assertRaisesRegex(util.KiwiError, "no signing key"):
            netdelete.keep_backup(fleet, self.keep)
        util.write_text(copy_key, "a-key\n")
        pack = backup.pack
        with mock.patch.object(backup, "pack", lambda n, files, when=None, key=None, without=(), second=None: pack(n, files, when, None, without)), \
                self.assertRaisesRegex(util.KiwiError, "not signed with this network's copy key"):
            netdelete.keep_backup(fleet, self.keep)
        self.assertTrue(netdelete.keep_backup(fleet, self.keep))
        listed = util.read_text(st.recipients)
        util.write_text(st.recipients, listed.replace("# recovery", "# kept by someone"))
        with self.assertRaisesRegex(util.KiwiError, "names no recovery key"):
            netdelete.keep_backup(fleet, self.keep)

    def test_a_key_of_the_other_kind_is_not_it_and_an_age_too_old_says_so(self):
        """Classic against a hybrid store or the other way round: another key. An age that cannot read a hybrid key says that, and is
        not taken for a wrong key."""
        from kiwiserver import store
        path = netdelete.keep_backup(self.network(), self.keep)
        try:
            other = store.keygen(not store.is_pq(self.recovery))[0]
        except store.AgeTooOld:
            other = None            # (this computer's age makes no hybrid key)
        if other:
            self.assertFalse(netdelete.is_the_key(self.f.path, other))
            with self.assertRaises(netdelete.NotTheKey):
                netdelete.open_kept(path, other)
        with mock.patch.object(store, "public_of", side_effect=store.AgeTooOld("age too old")):
            with self.assertRaises(store.AgeTooOld):
                netdelete.is_the_key(self.f.path, self.recovery)
            with self.assertRaises(store.AgeTooOld):
                netdelete.open_kept(path, self.recovery)

    def test_a_controller_key_is_not_the_recovery_key(self):
        """A controller's own key is on the store's list and opens the store, but only the recovery key is the way back."""
        from kiwiserver import store
        own = store.keyring_get(store.Store.for_fleet(self.f.path).store_id()) or ""
        self.assertTrue(store.is_identity(own))
        path = netdelete.keep_backup(self.network(), self.keep)
        self.assertFalse(netdelete.is_the_key(self.f.path, own))
        with self.assertRaises(netdelete.NotTheKey):
            netdelete.open_kept(path, own)

    def test_a_file_the_recovery_key_does_not_open_is_removed(self):
        """The recovery key is on the list, but the file it is checked with does not open with it (here: signed with another copy key):
        it is not left in the folder as a network backup. The outside review, 25 Dec 2026."""
        fleet = self.network()
        util.write_text(fleet.resolve_path("secrets/" + __import__("kiwiserver.store").store.COPY_KEY), "ab" * 32 + "\n")
        self.assertTrue(netdelete.is_the_key(self.f.path, self.recovery))
        with self.assertRaisesRegex(util.KiwiError, "does not open with the recovery key"):
            netdelete.keep_backup(fleet, self.keep, self.recovery)
        self.assertEqual(os.listdir(self.keep), [])

    STOPPED = """if True:
        import os, signal, sys
        sys.path.insert(0, sys.argv[1])
        from kiwiserver import backup, cli, netdelete, store
        netdelete._mount_of, netdelete._synced = (lambda p: ("ext4", "/dev/vda4")), (lambda d: "")
        real = store.decrypt_file

        def stopped(identity, path):            # (Stop in Kiwi Server: SIGTERM to the command, while age reads)
            os.kill(os.getpid(), signal.SIGTERM)
            return real(identity, path)
        key = sys.stdin.readline().strip()
        if sys.argv[3] == "open":
            data = open(netdelete.keep_backup(cli.config.Fleet.load(sys.argv[2]), sys.argv[4]), "rb").read()
            store.decrypt_file = stopped
            backup.open_copy(data, key)
        else:
            store.decrypt_file = stopped
            netdelete.keep_backup(cli.config.Fleet.load(sys.argv[2]), sys.argv[4], key)
        """

    def test_stopped_while_it_is_opened_nothing_stays(self):
        """SIGTERM (Stop in Kiwi Server, a shutdown) while age reads the network backup: what it was reading was staged in
        XDG_RUNTIME_DIR and stayed there, and the file stayed in the folder (the outside review, 25 Dec 2026). SIGKILL cannot be
        caught: the staged parts, encrypted, are in memory and go with the session."""
        for how in ("open", "kept"):
            with self.subTest(how):
                for n in os.listdir(self.keep):
                    os.unlink(os.path.join(self.keep, n))
                before = set(os.listdir(self.run_dir))
                r = subprocess.run([sys.executable, "-c", self.STOPPED, os.path.join(ROOT, "lib"), self.f.path, how, self.keep],
                                   input=self.recovery + "\n", capture_output=True, text=True, timeout=120)
                self.assertNotEqual(r.returncode, 0, r.stderr[-2000:])
                self.assertEqual([x for x in set(os.listdir(self.run_dir)) - before if x.startswith("kiwi-copy-")], [], r.stderr[-2000:])
                self.assertEqual(os.listdir(self.keep) if how == "kept" else [], [], r.stderr[-2000:])
                self.assertNotIn(self.recovery, r.stdout + r.stderr)

    def test_a_share_under_another_network_alias_goes_with_it(self):
        fleet = self.network()
        source = "archive.%s:/backup" % fleet.defaults["domain"]
        with mock.patch.object(netdelete, "_mount_of", return_value=("nfs4", source)), \
                self.assertRaisesRegex(util.KiwiError, "which goes with the network"):
            netdelete.place_for_backup(fleet, self.keep)

    def test_not_where_it_goes_with_the_network(self):
        fleet = self.network()
        with mock.patch.object(netdelete, "_synced", lambda d: self.keep):
            with self.assertRaisesRegex(util.KiwiError, "not into the synced folder"):
                netdelete.place_for_backup(fleet, os.path.join(self.keep))
        for kind, source, said in (("tmpfs", "tmpfs", "is in memory"), ("ramfs", "none", "is in memory"),
                                   ("cifs", "//%s/backup" % fleet.hosts["a"].hostname, "which goes with the network"),
                                   ("fuse.sshfs", "core@a:/srv", "which goes with the network")):
            with mock.patch.object(netdelete, "_mount_of", lambda p: (kind, source)), self.assertRaisesRegex(util.KiwiError, said):
                netdelete.place_for_backup(fleet, self.keep)
        with mock.patch.object(netdelete, "_mount_of", lambda p: ("nfs4", "nas.example.org:/backup")):
            self.assertEqual(netdelete.place_for_backup(fleet, self.keep), os.path.realpath(self.keep))      # a share outside it

    def test_the_mount_of_a_folder_is_read_as_the_kernel_says_it(self):
        info = ("22 1 0:21 / / rw - ext4 /dev/vda4 rw\n"
                "30 22 0:30 / /run/user/1000 rw - tmpfs tmpfs rw\n"
                "31 22 0:31 / /mnt/my\\040share rw - cifs //quince.home/b rw\n")
        with mock.patch.object(util, "read_text", lambda p: info), mock.patch.object(netdelete, "_mount_of", MOUNT_OF):
            self.assertEqual(netdelete._mount_of("/run/user/1000/kept"), ("tmpfs", "tmpfs"))
            self.assertEqual(netdelete._mount_of("/mnt/my share/x"), ("cifs", "//quince.home/b"))
            self.assertEqual(netdelete._mount_of("/home/x"), ("ext4", "/dev/vda4"))



@unittest.skipUnless(have("age") and have("age-keygen"), "age not installed")
class TestTryTheRecoveryKey(StoreBase):
    """`recovery --try`, which Delete network's window and the Recovery plan's Try… ask first, the key on its stdin."""
    def tried(self, key):
        out, given = io.StringIO(), io.StringIO(key + "\n")
        given.isatty = lambda: False
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch.object(sys, "stdin", given):
            try:
                rc = cli.main(["recovery", self.f.path, "--try"])
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue()

    def test_the_key_is_read_before_the_network_is_loaded(self):
        """Loading the network starts ssh-keygen, git and systemd-run, which had stdin with the key still in it (the outside review)."""
        recovery, load = self.init(), cli.load

        def eats(*a, **k):
            sys.stdin.read()
            return load(*a, **k)
        with mock.patch.object(cli, "load", eats):
            rc, out = self.tried(recovery)
        self.assertEqual(rc, 0, out)
        self.assertIn("this is the network's recovery key", out)

    def test_a_mistyped_key_is_not_this_networks_recovery_key(self):
        """Backlog 503: the Recovery plan's Try… showed age-keygen's 'did not take the key' for a typo."""
        recovery = self.init()
        typo = recovery[:-4] + ("Q" if recovery[-4] != "Q" else "P") + recovery[-3:]
        rc, out = self.tried(typo)
        self.assertEqual(rc, 1, out)
        self.assertIn("that is not this network's recovery key", out)
        self.assertNotIn("age-keygen", out)
        self.assertNotIn(typo, out)

    def test_without_a_secret_store_it_says_so(self):
        from kiwiserver import store
        rc, out = self.tried(store.keygen(False)[0])        # (a key age takes: the list of keys is looked at)
        self.assertEqual(rc, 1, out)
        self.assertIn("this network has no secret store", out)
        self.assertNotIn("Traceback", out)

    def test_on_a_terminal_the_key_is_asked_for_without_echo(self):
        key = self.init()
        given, out = io.StringIO(), io.StringIO()
        given.isatty = lambda: True
        with mock.patch.object(sys, "stdin", given), mock.patch("getpass.getpass", return_value=key) as prompt, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["recovery", self.f.path, "--try"])
        prompt.assert_called_once_with("recovery key: ")
        self.assertEqual(rc, 0, out.getvalue())
        self.assertNotIn(key, out.getvalue())


if __name__ == "__main__":
    unittest.main()
