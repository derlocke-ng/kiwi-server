"""What the network remembers has one keeper (fleetstate.py, docs/design/authority.md step 1): a
computer sends its changes as steps and takes the control node's state back. Before, each copy
kept its own, and the app showed machines the control node had applied as "changes not applied
yet" (21 Nov 2026)."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import controlsync as cs  # noqa: E402
from kiwiserver import fleetstate as fs  # noqa: E402
from kiwiserver.util import KiwiError  # noqa: E402


class Node:
    """A stand-in for the control node's /api/v1/state: it keeps a state and takes steps."""
    def __init__(self, test, state=None, down=False, old=False):
        self.dir = test.enterContext(tempfile.TemporaryDirectory())
        self.down, self.old, self.sent = down, old, []
        if state is not None:
            fs._write(self.dir, state)

    def call(self, method, path, body=None):
        if self.down:
            raise KiwiError("the control node does not answer")
        if self.old:
            return 404, {"error": "not here"}
        self.sent.append(body["steps"])
        return 200, {"state": fs.receive(self.dir, body["steps"])}


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("KIWI_CONTROL_HOST", None)

    def joined(self):
        os.makedirs(os.path.join(self.dir, "control"), exist_ok=True)
        with open(os.path.join(self.dir, fs.REMOTE), "w") as fh:
            json.dump({"url": "https://control.home"}, fh)


class TestSteps(Base):
    def test_diff_then_apply_gives_the_after(self):
        before = {"applied": {"lime": 1, "sorbet": 2}, "off": {"quince": 5}, "standby_links": ["a"]}
        after = {"applied": {"lime": 3, "medlar": 4}, "standby_links": ["a", "b"], "hold": {"lime": ["x"]}}
        steps = fs.diff(before, after)
        self.assertEqual(fs.apply(json.loads(json.dumps(before)), steps), after)

    def test_changes_to_other_machines_meet_without_loss(self):
        # two computers change different lines: the keeper ends with both
        keeper = {"applied": {"lime": 1, "sorbet": 1}}
        a = fs.diff(keeper, {"applied": {"lime": 9, "sorbet": 1}})
        b = fs.diff(keeper, {"applied": {"lime": 1, "sorbet": 7}})
        self.assertEqual(fs.apply(fs.apply(dict(keeper, applied=dict(keeper["applied"])), a), b),
                         {"applied": {"lime": 9, "sorbet": 7}})

    def test_a_map_gone_here_goes_line_by_line(self):
        # power on clears the last mark and drops the map: the keeper keeps the others' marks
        steps = fs.diff({"off": {"sorbet": 1}}, {})
        self.assertEqual(steps, [["del", ["off", "sorbet"]]])
        self.assertEqual(fs.apply({"off": {"sorbet": 1, "lime": 2}}, steps), {"off": {"lime": 2}})

    def test_a_list_of_names_changes_item_by_item(self):
        keeper = {"standby_links": ["lime", "quince"]}
        here = fs.diff({"standby_links": ["lime", "quince"]}, {"standby_links": ["lime", "quince", "medlar"]})
        there = fs.diff({"standby_links": ["lime", "quince"]}, {"standby_links": ["quince"]})
        self.assertEqual(here, [["add", ["standby_links"], "medlar"]])
        self.assertEqual(fs.apply(fs.apply(keeper, there), here), {"standby_links": ["medlar", "quince"]})

    def test_a_step_that_does_not_fit_is_left_out(self):
        state = {"applied": 5}
        fs.apply(state, [["set", ["applied", "lime"], 1], ["del", ["nothing", "here"]], ["boom"], "x"])
        self.assertEqual(state, {"applied": 5})


class TestChange(Base):
    def test_notes_kept_before_a_restart_give_way_to_newer_changes(self):
        fs._write(self.dir, {"apply_waiting": {"fig": 1}})
        with mock.patch.object(fs.time, "time", return_value=100):
            steps = fs.planned(self.dir, lambda: fs.change(self.dir, lambda s: (s.clear(), s.update(applied={"fig": 100}, control_url="here"))))
        with mock.patch.object(fs.time, "time", return_value=200):
            fs.change(self.dir, lambda s: s.update(applied={"fig": 200}, apply_waiting={"fig": "update"}))
        with mock.patch.object(fs.time, "time", return_value=300):
            self.assertEqual(fs.receive(self.dir, steps), {"applied": {"fig": 200}, "apply_waiting": {"fig": "update"}, "control_url": "here"})
            self.assertEqual(fs._times(self.dir)['["control_url"]'], 100)

    def test_a_broken_install_map_does_not_hide_backup_notes(self):
        with open(fs.path(self.dir), "w") as f:
            f.write('{"installed_media":false,"backup_clients":{"lime":["gate"]}}')
        self.assertEqual(fs.read(self.dir)["backup_clients"], {"lime": ["gate"]})
        self.assertNotIn("installed_media", fs.read(self.dir))

    def test_a_sync_cannot_finish_a_different_install(self):
        def started(key, pending):
            return {"server_installs": {"netcup:7": dict(name="gate", key=key, target="ucore", media=key, pending=pending)}}
        # A delayed finish must never give its "finished" to an unrelated image on the keeper.
        finish = fs.diff(started("one", True), started("one", False))
        with mock.patch.object(fs.time, "time", return_value=50):
            fs.change(self.dir, lambda s: s.update(started("one", True)))
        with mock.patch.object(fs.time, "time", return_value=200):
            fs.change(self.dir, lambda s: s.update(started("two", True)))
        for at in (100, 200, 300):
            with self.subTest(at=at):
                self.assertEqual(fs.receive(self.dir, fs._timed(finish, at)), started("two", True))
        # A match counts even on a controller whose clock runs slow.
        end = fs.diff(started("two", True), started("two", False))
        self.assertEqual(fs.receive(self.dir, fs._timed(end, 150)), started("two", False))

    def test_a_finish_waiting_in_the_outbox_belongs_to_its_own_key(self):
        self.joined()
        one = dict(name="gate", key="one", target="ucore", media="first", pending=True)
        fs._write(self.dir, {"server_installs": {"netcup:7": one}})
        fs.change(self.dir, lambda s: s["server_installs"]["netcup:7"].update(pending=False))
        theirs = {"server_installs": {"netcup:7": dict(one, key="two", media="second")}}
        fs.take(self.dir, theirs)
        self.assertEqual(fs.read(self.dir), theirs)

    def test_a_delayed_start_and_finish_cannot_replace_a_pending_key(self):
        one = dict(name="gate", key="one", target="ucore", media="first", pending=True)
        two = dict(one, key="two", media="second")
        fs._write(self.dir, {"server_installs": {"netcup:7": two}})
        line = ["server_installs", "netcup:7"]
        steps = [["set", line, one], ["set", line, dict(one, pending=False)]]
        self.assertEqual(fs.receive(self.dir, fs._timed(steps, 300))["server_installs"]["netcup:7"], two)
        steps[0][2] = dict(one, replaces="two")
        self.assertEqual(fs.receive(self.dir, fs._timed(steps, 300))["server_installs"]["netcup:7"], dict(one, pending=False))

    def test_a_start_after_a_finished_install_counts_from_a_slow_clock_too(self):
        """Dropped, the finished one came back to the controller as the newest: a restart then started the installer still attached."""
        line, now = ["server_installs", "netcup:7"], int(time.time())       # (times of long ago are not kept)
        one = dict(name="gate", key="one", target="ucore", media="first", pending=False)
        two = dict(one, key="two", media="second", pending=True, finished={"key": "one", "media": "first"})
        for start, left in ((two, two), (dict(two, finished={"key": "none", "media": "older"}), one)):
            with self.subTest(start=start):
                fs._write(self.dir, {})
                fs.receive(self.dir, fs._timed([["set", line, one]], now))
                self.assertEqual(fs.receive(self.dir, fs._timed([["set", line, start]], now - 10))["server_installs"]["netcup:7"], left)
        # the same start once more, after its own end, changes nothing
        fs._write(self.dir, {"server_installs": {"netcup:7": one}})
        ended = dict(one, key="two", media="second")
        for step in (two, ended, two):
            state = fs.receive(self.dir, fs._timed([["set", line, step]], now + 5 if step is ended else now - 10))
        self.assertEqual(state["server_installs"]["netcup:7"], ended)
        for at in (now + 5, now + 50):          # (nor in the same second, nor from a clock that is fast, nor without a time)
            self.assertEqual(fs.receive(self.dir, fs._timed([["set", line, two]], at))["server_installs"]["netcup:7"], ended)
        self.assertEqual(fs.apply({"server_installs": {"netcup:7": dict(ended)}}, [["set", line, two]])["server_installs"]["netcup:7"], ended)

    def test_a_sync_cannot_drop_a_pending_install(self):
        line = ["server_installs", "netcup:7"]
        old = dict(name="gate", key="one", target="ucore", media="first", pending=True)
        for step in (["del", line], ["del", line[:1]], ["set", line[:1], {}], ["set", line + ["pending"], False]):
            with self.subTest(step=step):
                fs._write(self.dir, {"server_installs": {"netcup:7": old}})
                state = fs.receive(self.dir, [step, ["set", ["applied", "lime"], 1]])
                self.assertEqual(state, {"server_installs": {"netcup:7": old}, "applied": {"lime": 1}})

    def test_a_bad_install_step_does_not_break_the_next_one(self):
        line = ["server_installs", "netcup:7"]
        new = dict(name="gate", key="one", target="ucore", media="first", pending=True)
        for where in (line[:1], line):
            with self.subTest(where=where):
                state = fs.apply({}, [["set", where, "bad"], ["set", line, new]])
                self.assertEqual(state, {"server_installs": {"netcup:7": new}})

    def test_invalid_server_numbers_are_confronted_when_read(self):
        record = dict(name="gate", key="one", target="ucore", media="first", pending=True)
        for sid in ("²", "٧"):
            with self.subTest(sid=sid):
                with open(fs.path(self.dir), "w") as f:
                    json.dump({"server_installs": {"netcup:" + sid: record}}, f)
                with self.assertRaises(KiwiError):
                    fs.read(self.dir, strict=True)

    def test_no_writer_replaces_unreadable_install_records(self):
        for bad in ('{"installed_media":', '{"applied":[]}', '{"installed_media":false}', '{"server_installs":{"netcup:7":0}}'):
            for write in (lambda: fs.change(self.dir, lambda s: s.update(other=1)),
                          lambda: fs.receive(self.dir, [["set", ["other"], 1]]), lambda: fs.take(self.dir, {})):
                with self.subTest(bad=bad):
                    with open(fs.path(self.dir), "w") as f:
                        f.write(bad)
                    with self.assertRaises(KiwiError):
                        write()
                    with open(fs.path(self.dir)) as f:
                        self.assertEqual(f.read(), bad)

    def test_sync_cannot_put_a_broken_map_in_place(self):
        before = {"installed_media": {"gate": "one"}}
        fs._write(self.dir, before)
        for write in (lambda: fs.receive(self.dir, [["set", ["installed_media"], []]]), lambda: fs.take(self.dir, {"applied": 3})):
            with self.assertRaises(KiwiError):
                write()
            self.assertEqual(fs.read(self.dir), before)

    def test_without_a_control_node_nothing_waits(self):
        fs.change(self.dir, lambda s: s.setdefault("applied", {}).__setitem__("lime", 1))
        self.assertEqual(fs.read(self.dir), {"applied": {"lime": 1}})
        self.assertEqual(fs.outbox(self.dir), [])

    def test_with_a_control_node_the_steps_wait_for_the_sync(self):
        self.joined()
        fs.change(self.dir, lambda s: s.setdefault("applied", {}).__setitem__("lime", 1))
        fs.change(self.dir, lambda s: s.setdefault("off", {}).__setitem__("sorbet", 2))
        self.assertEqual([x[:3] for x in fs.outbox(self.dir)], [["set", ["applied", "lime"], 1], ["set", ["off", "sorbet"], 2]])
        self.assertTrue(all(isinstance(x[3], int) for x in fs.outbox(self.dir)))       # each with the time it was made

    def test_on_the_control_node_itself_it_keeps_its_own(self):
        self.joined()
        os.environ["KIWI_CONTROL_HOST"] = "papaya"
        fs.change(self.dir, lambda s: s.setdefault("applied", {}).__setitem__("lime", 1))
        self.assertEqual(fs.outbox(self.dir), [])

    def test_a_change_that_changes_nothing_sends_nothing(self):
        self.joined()
        fs.change(self.dir, lambda s: s.get("hold", {}).pop("lime", None))
        self.assertEqual(fs.outbox(self.dir), [])
        self.assertFalse(os.path.exists(fs.path(self.dir)))


class TestTrade(Base):
    def test_sync_keeps_every_broken_outbox_and_warns_where(self):
        self.joined()
        fs.mark_handed(self.dir)
        path = os.path.join(self.dir, fs.OUTBOX)
        folder = os.path.dirname(path)
        node = Node(self, {"applied": {"pear": 2}, "backup_clients": {"lime": ["gate"]}})
        kept = {}
        for bad in ("[", "{}", "[null]", '[["set", [], 1, 5]]', '[["set", ["applied", {}], 1, 5]]', '[["del", ["applied"], null, true]]',
                    '[["set", ["server_installs", "netcup:7"], {}, 5]]', '[["set", ["applied", true], 3, 5]]', "["):
            with self.subTest(bad=bad):
                before = set(os.listdir(folder))
                with open(path, "w") as f:
                    f.write(bad)
                with contextlib.redirect_stderr(io.StringIO()) as warning:
                    self.assertTrue(cs.trade_state(self.dir, node))
                self.assertEqual(node.sent[-1], [])
                self.assertEqual(fs.read(self.dir), fs.read(node.dir))
                self.assertFalse(os.path.exists(path))
                saved, = set(os.listdir(folder)) - before
                kept[os.path.join(folder, saved)] = bad
                self.assertIn("warning", warning.getvalue())
                self.assertIn(os.path.join(folder, saved), warning.getvalue())
        for saved, bad in kept.items():
            with open(saved) as f:
                self.assertEqual(f.read(), bad)

    def test_one_bad_line_keeps_the_started_install_beside_it(self):
        self.joined()
        fs.mark_handed(self.dir)
        path = os.path.join(self.dir, fs.OUTBOX)
        started = {"name": "gate", "key": "a.iso", "media": "a", "target": "ucore", "pending": True}
        fs.change(self.dir, lambda s: s.update(server_installs={"netcup:7": started}, installed_media={"gate": "a"}), strict=True)
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(text.rstrip().rstrip("]") + '], ["set", [], 1, 5]]')
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            self.assertTrue(cs.trade_state(self.dir, Node(self)))
        self.assertIn("some of the changes", warning.getvalue())
        self.assertEqual(fs.read(self.dir)["server_installs"], {"netcup:7": started})
        self.assertEqual(fs.read(self.dir)["installed_media"], {"gate": "a"})

    def test_an_apply_can_save_and_sync_after_an_unreadable_outbox(self):
        self.joined()
        path = os.path.join(self.dir, fs.OUTBOX)
        with open(path, "wb") as f:
            f.write(b"\xff")
        with contextlib.redirect_stderr(io.StringIO()) as warning:
            fs.change(self.dir, lambda s: s.update(applied={"lime": 1}), strict=True)
        self.assertIn(path, warning.getvalue())
        self.assertEqual(fs.outbox(self.dir)[0][:3], ["set", ["applied", "lime"], 1])
        node = Node(self)
        self.assertTrue(cs.trade_state(self.dir, node))
        self.assertEqual(fs.read(node.dir), {"applied": {"lime": 1}})
        self.assertFalse(fs.outbox(self.dir))

    def test_pull_and_push_go_on_after_a_broken_outbox(self):
        self.joined()
        node = Node(self, {"applied": {"pear": 2}})
        for sync, move in ((cs.pull_api, "_pull_api"), (cs.push_api, "_push_api")):
            with open(os.path.join(self.dir, fs.OUTBOX), "w") as f:
                f.write("[")
            with mock.patch.object(cs, move, return_value=(1, node)) as called, contextlib.redirect_stderr(io.StringIO()) as warning:
                self.assertEqual(sync(self.dir, "fleet.yaml"), 1)
                called.assert_called_once()
                self.assertIn(fs.OUTBOX, warning.getvalue())
                self.assertEqual(fs.read(self.dir), fs.read(node.dir))

    def test_the_control_nodes_state_becomes_this_copys(self):
        # the case of 21 Nov: the control node applied lime with what it has now; this copy
        # remembered an older apply of its own and called lime changed
        self.joined()
        fs._write(self.dir, {"applied": {"lime": 100}, "rendered": {"lime": "v2:old"}})
        node = Node(self, {"applied": {"lime": 200}, "rendered": {"lime": "v2:new"}})
        self.assertTrue(cs.trade_state(self.dir, node))
        self.assertEqual(fs.read(self.dir), {"applied": {"lime": 200}, "rendered": {"lime": "v2:new"}})

    def test_newer_applies_from_here_are_handed_over_once(self):
        self.joined()
        fs._write(self.dir, {"applied": {"lime": 300, "sorbet": 50}, "rendered": {"lime": "v2:here", "sorbet": "v2:s"},
                             "copy": {"hosts": {"medlar": 90}, "boot": {"medlar": {"at": 90, "name": "20261226T030000Z.age"}}},
                             "off": {"quince": 70}, "hold": {"lime": ["kn-vault"]}})
        node = Node(self, {"applied": {"lime": 200, "sorbet": 60}, "rendered": {"lime": "v2:there", "sorbet": "v2:t"}})
        cs.trade_state(self.dir, node)
        got = fs.read(node.dir)
        self.assertEqual(got["applied"], {"lime": 300, "sorbet": 60})
        self.assertEqual(got["rendered"], {"lime": "v2:here", "sorbet": "v2:t"})
        self.assertEqual(got["copy"], {"hosts": {"medlar": 90}, "boot": {"medlar": {"at": 90, "name": "20261226T030000Z.age"}}})
        self.assertEqual((got["off"], got["hold"]), ({"quince": 70}, {"lime": ["kn-vault"]}))    # switched off, held back from here
        self.assertEqual(fs.read(self.dir), got)
        node.sent.clear()
        cs.trade_state(self.dir, node)          # handed over once: the next exchange sends only new changes
        self.assertEqual(node.sent, [[]])

    def test_changes_made_here_go_and_stay_until_taken(self):
        self.joined()
        fs.mark_handed(self.dir)
        fs.change(self.dir, lambda s: s.setdefault("applied", {}).__setitem__("lime", 5))
        self.assertFalse(cs.trade_state(self.dir, Node(self, down=True)))
        self.assertEqual(len(fs.outbox(self.dir)), 1)          # not lost while the node is away
        node = Node(self, {"applied": {"sorbet": 1}})
        self.assertTrue(cs.trade_state(self.dir, node))
        self.assertEqual(fs.read(self.dir), {"applied": {"sorbet": 1, "lime": 5}})
        self.assertEqual(fs.outbox(self.dir), [])

    def test_an_old_change_gives_way_to_a_newer_one(self):
        # the review of 22 Nov 2026: an outbox sent hours later wrote over newer values on the keeper
        import time
        keeper, t = self.enterContext(tempfile.TemporaryDirectory()), int(time.time())
        fs.receive(keeper, [["set", ["applied", "lime"], t, t]])
        fs.receive(keeper, [["set", ["applied", "lime"], t - 3600, t - 3600], ["set", ["applied", "quince"], t - 60, t - 60]])
        self.assertEqual(fs.read(keeper), {"applied": {"lime": t, "quince": t - 60}})
        fs.receive(keeper, [["set", ["off", "sorbet"], 7]])                          # one without a time: taken
        self.assertEqual(fs.read(keeper)["off"], {"sorbet": 7})

    def test_an_older_control_node_leaves_this_copy_as_it_is(self):
        self.joined()
        fs._write(self.dir, {"applied": {"lime": 1}})
        self.assertFalse(cs.trade_state(self.dir, Node(self, old=True)))
        self.assertEqual(fs.read(self.dir), {"applied": {"lime": 1}})
        self.assertFalse(fs.handed(self.dir))

    def test_a_change_made_while_the_answer_travels_is_kept(self):
        # take() replays what the outbox holds beyond what the node took
        self.joined()
        fs.mark_handed(self.dir)
        fs.change(self.dir, lambda s: s.setdefault("applied", {}).__setitem__("lime", 5))
        sent = len(fs.outbox(self.dir))
        fs.change(self.dir, lambda s: s.setdefault("off", {}).__setitem__("quince", 6))
        fs.take(self.dir, {"applied": {"lime": 5}}, sent)
        self.assertEqual(fs.read(self.dir), {"applied": {"lime": 5}, "off": {"quince": 6}})
        self.assertEqual([x[:3] for x in fs.outbox(self.dir)], [["set", ["off", "quince"], 6]])


class TestOneSync(Base):
    def test_temp_files_are_private_to_each_sync(self):
        # 21 Nov 2026: two syncs at once shared control/.pull.age
        import threading
        from kiwiserver import util
        names = set()

        def name():
            names.add(util.tmp_name(os.path.join(self.dir, "control", ".pull.age")))
        ts = [threading.Thread(target=name) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(len(names), 4)

    def test_what_was_noted_is_told_to_the_control_node_at_once(self):
        # 26 Dec 2026, the simulated network: `accounts role NAME admin` on a controller stopped with "'tuple' object has
        # no attribute 'call'": api_for gives (api, key), and only the api trades
        from types import SimpleNamespace
        from kiwiserver import cli
        self.joined()
        fs._write(self.dir, {"applied": {"lime": 300}})
        node = Node(self, {"applied": {"lime": 200}})
        with mock.patch.object(cs, "api_for", return_value=(node, b"key")), mock.patch.object(cli.util, "warn") as warn:
            cli.state_told(SimpleNamespace(dir=self.dir))
        self.assertEqual(fs.read(node.dir)["applied"], {"lime": 300})
        warn.assert_not_called()

    def test_one_sync_at_a_time_and_again_inside(self):
        with cs.one_sync(self.dir):
            with cs.one_sync(self.dir):     # a pull that becomes a push
                pass


if __name__ == "__main__":
    unittest.main()
