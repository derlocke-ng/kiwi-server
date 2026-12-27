"""The recovery key of a new network is asked for once (backlog 224): on the page (test_kiwiserver, TestFirstRunPage), in a
terminal and in Kiwi Server; here how long the control node keeps it, and what the terminal does."""
import contextlib
import io
import os
import re
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "lib"))

from kiwiserver import cli, control  # noqa: E402

KEY = "AGE-SECRET-KEY-1" + "Q" * 50 + "ABCD1234"


class OnTheControlNode(unittest.TestCase):
    def setUp(self):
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


class InKiwiServer(unittest.TestCase):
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
