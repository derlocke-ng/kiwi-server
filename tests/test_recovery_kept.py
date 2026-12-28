"""The recovery key of a new network is asked for once (backlog 224): on the page (test_kiwiserver, TestFirstRunPage), in a
terminal and in Kiwi Server; here how long the control node keeps it, and what the terminal does."""
import ast
import contextlib
import io
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

from kiwi_test import own_network

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

from kiwiserver import cli, control, util  # noqa: E402

KEY = "AGE-SECRET-KEY-1" + "Q" * 50 + "ABCD1234"


class OnTheControlNode(unittest.TestCase):
    def setUp(self):
        own_network(self)
        self.now, self.said = [1000.0], []
        self.c = control.Control.__new__(control.Control)
        self.c.clock = lambda: self.now[0]
        self.c.audit = lambda user, what, **k: self.said.append((user, what))

    def test_it_is_kept_until_it_was_typed_back_or_a_quarter_of_an_hour(self):
        self.assertFalse(self.c.recovery_kept(KEY[-8:], "s1"))              # none was shown
        self.c.recovery_shown(KEY, "s1")
        self.assertFalse(self.c.recovery_kept("ABCD1235", "s1"))
        self.assertFalse(self.c.recovery_kept("", "s1"))
        self.assertEqual((self.c.recovery_again("s1"), self.said), (KEY, []))
        self.assertTrue(self.c.recovery_kept("abcd 1234", "s1", "anna"))
        self.assertEqual([u for u, _w in self.said], ["anna"])
        self.assertIsNone(self.c.recovery_again("s1"))
        self.c.recovery_shown(KEY, "s1")
        self.now[0] += self.c.MOVE_KEY_MINUTES * 60 + 1
        self.assertFalse(self.c.recovery_kept(KEY[-8:], "s1"))
        self.assertIsNone(self.c._recovery_shown)                           # and nothing of it stays in memory

    def test_another_login_never_sees_it(self):
        self.c.recovery_shown(KEY, "s1")
        self.assertIsNone(self.c.recovery_again("s2"))
        self.assertFalse(self.c.recovery_kept(KEY[-8:], "s2"))
        self.assertEqual(self.c.recovery_again("s1"), KEY)
        self.c.recovery_shown(KEY, "")                                      # (no session: never shown again)
        self.assertIsNone(self.c.recovery_again(""))


class InATerminal(unittest.TestCase):
    def test_init_asks_until_it_is_right(self):
        typed, asked = iter(["", "not it", " %s " % KEY[-8:].lower()]), []
        out = io.StringIO()
        with mock.patch("builtins.input", lambda prompt="": asked.append(prompt) or next(typed)), contextlib.redirect_stdout(out):
            cli.typed_back(KEY)
        self.assertEqual(asked, ["Its last 8 characters: "] * 3)
        self.assertEqual(out.getvalue().count("Those are not its last 8 characters"), 2)


    def test_a_full_disk_is_a_sentence_and_the_key_of_a_store_that_exists_is_shown_first(self):
        own_network(self)
        class Store:
            made, left = None, []

            def exists(self):
                return False

            def init(self, **_how):
                self.made = makes
                raise OSError(28, "No space left on device")
        for makes, says in (((KEY, True), "the secret store is made, and a step after it failed: "), (None, "no secret store was made: ")):
            out, err = io.StringIO(), io.StringIO()
            with tempfile.TemporaryDirectory() as d, mock.patch.object(cli.store.Store, "for_fleet", lambda *a: Store()), \
                    mock.patch.object(cli, "save_store", lambda args, busy=None: True), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                with open(os.path.join(d, "fleet.yaml"), "w") as f:
                    f.write("hosts: {}\n")
                rc = cli.main(["secrets", "init", os.path.join(d, "fleet.yaml")])
            self.assertEqual((rc, KEY in out.getvalue()), (1, bool(makes)))
            self.assertIn("error: " + says + "[Errno 28] No space left on device", err.getvalue())
            self.assertNotIn(KEY, err.getvalue())

    def test_a_write_that_fails_leaves_the_file_as_it_was_and_nothing_beside_it(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a")
            util.write_text(path, "before")
            with mock.patch.object(util, "settle", mock.Mock(side_effect=OSError(28, "No space left on device"))), self.assertRaises(OSError):
                util.write_text(path, "after")
            self.assertEqual((os.listdir(d), util.read_text(path)), (["a"], "before"))


class InKiwiServer(unittest.TestCase):
    def test_a_key_in_the_output_is_shown_also_when_a_later_step_failed(self):
        """Protect dropped it: a store nobody has the recovery key of."""
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui")) as f:
            app = ast.parse(f.read())
        fn = next(n for n in app.body if isinstance(n, ast.FunctionDef) and n.name == "store_made")
        where = {"re": re}
        exec(compile(ast.Module([fn], []), "kiwi-server-gui", "exec"), where)
        made, out = where["store_made"], ":: made\n\n  %s\n" % KEY
        self.assertEqual(made(0, out, "warning: x\n"), (KEY, ""))
        self.assertEqual(made(1, out, "error: no space left\n"), (KEY, "no space left"))
        self.assertEqual(made(1, out, "warning: changes in secrets/ were not saved\n"), (KEY, "changes in secrets/ were not saved"))
        self.assertEqual(made(1, out, ""), (KEY, "(the recovery key)"))         # (never the key a second time)
        self.assertEqual(made(1, "", "error: age is missing\n"), ("", "age is missing"))
        self.assertEqual(made(1, "", ""), ("", "?"))
        # Protect shows what it gives, the key before anything else
        protect = next(n for n in ast.walk(app) if isinstance(n, ast.FunctionDef) and n.name == "protect")
        done = ast.unparse(next(n for n in ast.walk(protect) if isinstance(n, ast.FunctionDef) and n.name == "done"))
        self.assertIn("(key, error) = store_made(rc, out, err)\n    if key:\n        RecoveryKeyDialog(key, error)", done.replace("key, error = ", "(key, error) = "))

    def test_the_key_is_never_shown_twice_whichever_stream_carried_it(self):
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui")) as f:
            app = ast.parse(f.read())
        fns = [n for n in app.body if isinstance(n, ast.FunctionDef) and n.name in ("store_made", "made_with_errors")]
        where = {"re": re}
        exec(compile(ast.Module(fns, []), "kiwi-server-gui", "exec"), where)
        made, said = where["store_made"], where["made_with_errors"]
        self.assertEqual(made(1, ":: made\n  %s\n" % KEY, "error: cannot keep %s\n" % KEY), (KEY, "cannot keep (the recovery key)"))
        # the command's own sentence is not said twice
        self.assertEqual(said("the secret store is made, and a step after it failed: no space left"),
                         "The secret store is made, and a step after it failed: no space left")
        self.assertEqual(said("the keyring did not take it"), "The secret store is made, then a step failed: the keyring did not take it")

    def test_the_control_nodes_setup_keeps_the_key_of_a_store_whose_step_failed(self):
        """Its worker read the key only from a step that ended well: a store was made and nobody had its recovery key."""
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui")) as f:
            app = ast.parse(f.read())
        work = [ast.unparse(n) for n in ast.walk(app) if isinstance(n, ast.FunctionDef) and n.name == "work"
                and "['secrets', 'init']" in ast.unparse(n)]                       # the one that makes a store
        self.assertEqual(len(work), 1)
        src = work[0]
        self.assertIn("recovery = store_made(rc, out, '')[0] or recovery", src)
        self.assertLess(src.index("store_made(rc, out, '')"), src.index("if rc != 0"))           # read before the step's failure ends it
        self.assertIn("out = out.replace(recovery, '(the recovery key)')", src)                   # and never in what went wrong
        self.assertNotIn("startswith('AGE-SECRET-KEY-')", src)                                    # one reading of a key, store_made's

    def test_a_write_that_is_stopped_half_way_leaves_nothing_beside_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "f")
            with mock.patch.object(util, "settle", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                util._write(path, "x", 0o600, False)
            self.assertEqual(os.listdir(d), [])

    def test_the_first_key_says_when_it_is_needed_again(self):
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui")) as f:
            done = f.read().split("class SetupWizard", 1)[1].split('label="Details"', 1)[0]
        self.assertIn("keyring", done.split("if key:")[-1])
        self.assertIn("open the secret store", done.split("if key:")[-1])

    def test_every_place_that_shows_it_asks_for_its_end(self):
        with open(os.path.join(HERE, "..", "gui", "kiwi-server-gui")) as f:
            app = f.read()
        self.assertEqual(len(re.findall(r"\btyped_back\((?!key, button)", app)), 3)       # Set up a network, Protect, the control node
        self.assertNotIn("Written down", app)
        self.assertEqual(len(re.findall(r"\bKEEP_KEY\b(?! =)", app)), 3)


if __name__ == "__main__":
    unittest.main()
