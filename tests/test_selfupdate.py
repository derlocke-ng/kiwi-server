"""The control node updates itself first (selfupdate.py): the owner, 13 Dec 2026."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import selfupdate  # noqa: E402


class SelfUpdateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def test_the_newest_release_and_which_is_later(self):
        self.assertEqual(selfupdate.newest(fetch=lambda url: json.dumps({"tag_name": "v2.347.2"}).encode()), "2.347.2")
        self.assertEqual(selfupdate.newest(fetch=lambda url: b"not json"), "")

        def away(url):
            raise OSError("no network")
        self.assertEqual(selfupdate.newest(fetch=away), "")            # nothing goes first then
        self.assertTrue(selfupdate.newer("2.347.0", "2.347.2"))
        self.assertTrue(selfupdate.newer("2.99.9", "2.100.0"))         # by number, not by text
        self.assertFalse(selfupdate.newer("2.347.2", "2.347.2"))
        self.assertFalse(selfupdate.newer("2.347.2", ""))

    def test_a_hand_over_waits_for_the_restart_or_for_its_fallback(self):
        selfupdate.hand_over(self.tmp, "anna", "2.347.0", "2.347.2", 1000.0)
        self.assertIsNone(selfupdate.due(self.tmp, "2.347.0", 1010.0))             # the restart has not come
        self.assertEqual(selfupdate.due(self.tmp, "2.347.2", 1060.0)["moved"], True)  # back on the newer release
        selfupdate.ended(self.tmp, 1020.0)
        self.assertIsNone(selfupdate.due(self.tmp, "2.347.0", 1020.0 + selfupdate.FALLBACK - 1))
        got = selfupdate.due(self.tmp, "2.347.0", 1020.0 + selfupdate.FALLBACK)
        self.assertEqual((got["moved"], got["user"]), (False, "anna"))             # no restart: on this release after all

    def test_a_hand_over_is_kept_until_its_update_ended_and_never_dropped_silently(self):
        """The research of 13 Dec 2026: it was deleted before the update started, the fallback could start the update
        while the node's own apply still pulled its image (the restart then cut it for good), and one that waited too
        long (a store that stayed closed) vanished without a word."""
        selfupdate.hand_over(self.tmp, "anna", "2.347.0", "2.347.2", 1000.0)
        selfupdate.ended(self.tmp, 1020.0)
        late = 1020.0 + selfupdate.FALLBACK
        selfupdate.started(self.tmp, "job1", "2.347.0")                            # the fallback: on the old release
        self.assertIsNone(selfupdate.due(self.tmp, "2.347.0", late + 5))           # it runs: not twice
        again = selfupdate.due(self.tmp, "2.347.2", late + 60)                     # the restart came late and cut it
        self.assertEqual((again["moved"], again["job"]), (True, "job1"))
        selfupdate.started(self.tmp, "job2", "2.347.2")
        self.assertIsNone(selfupdate.due(self.tmp, "2.347.2", late + 120))         # on the newer release: once
        self.assertEqual(selfupdate.read(self.tmp)["job"], "job2")                 # kept until that job has ended
        # never started in time: said by the caller (expired), not dropped here
        selfupdate.done(self.tmp)
        selfupdate.hand_over(self.tmp, "anna", "2.347.0", "2.347.2", 1000.0)
        old = selfupdate.due(self.tmp, "2.347.2", 1000.0 + selfupdate.VALID + selfupdate.FALLBACK + 1)
        self.assertTrue(old["expired"])
        self.assertIsNotNone(selfupdate.read(self.tmp))


if __name__ == "__main__":
    unittest.main()
