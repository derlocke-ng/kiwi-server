"""The message after a restart nobody planned (docs/design/unlock.md; the coordinator's word of 25 Dec 2026 from the owner's
words): told in both cases, waiting and back, one message for one look, never twice for the same restart."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

from kiwiserver import health, util  # noqa: E402

NOW = time.mktime((2026, 12, 25, 4, 20, 0, 0, 0, -1))
AT = NOW - 8 * 60                                       # 04:12


def waits(host, n=1):
    """A watchdog's "locked" event as health.update gives it on."""
    return {"kind": "did", "level": "bad", "text": "%s is waiting for unlock at boot: it waits for Unlock disk" % host,
            "host": host, "what": "locked", "first": n == 1}


class TestRestartNews(unittest.TestCase):
    def test_one_that_waits(self):
        got = health.restarts({}, [waits("quince")], [], {"quince": AT}, NOW)
        self.assertEqual([(e["title"], e["text"], e["go"]) for e in got],
                         [("quince waits for unlock", "Restarted %s. Tap to unlock." % util.at(AT), "/hosts/quince")])
        self.assertEqual(health.message(got, "home")[0], "Kiwi home: quince waits for unlock")
        self.assertEqual(health.message(got, "home")[1:], ("Restarted %s. Tap to unlock." % util.at(AT), "bad"))

    def test_one_that_tang_unlocked(self):
        got = health.restarts({}, [], [{"host": "quince", "at": AT, "how": "tang"}], {}, NOW)
        self.assertEqual([(e["title"], e["text"], e["level"]) for e in got],
                         [("quince restarted", "%s, not planned. Unlocked by Tang." % util.at(AT), "info")])
        self.assertLessEqual(len(got[0]["text"]), 50)

    def test_a_power_cut_is_one_message(self):
        got = health.restarts({}, [waits("lime")], [{"host": "quince", "at": AT + 30, "how": "tang"},
                                                    {"host": "lychee", "at": AT + 20, "how": "tang"}], {"lime": AT}, NOW)
        self.assertEqual(len(got), 1)
        self.assertEqual((got[0]["title"], got[0]["text"], got[0]["go"]),
                         ("3 machines restarted", "%s. Waiting: lime. Unlocked: lychee, quince." % util.at(AT), "/unlock"))

    def test_never_twice_for_one_restart(self):
        state = {}
        health.restarts(state, [waits("lime")], [], {"lime": AT}, NOW)
        # a person unlocked it, or its Tang server came back: it reports from that same restart
        self.assertEqual(health.restarts(state, [], [{"host": "lime", "at": AT + 60, "how": "tang"}], {}, NOW + 300), [])
        # a reminder that it still waits is no new restart
        self.assertEqual(health.restarts(state, [waits("lime", n=2)], [], {}, NOW)[0]["text"], waits("lime")["text"])
        # a restart of another day is news again
        later = NOW + 2 * 86400
        self.assertEqual(health.restarts(state, [], [{"host": "lime", "at": later - 60, "how": "tang"}], {}, later)[0]["title"],
                         "lime restarted")

    def test_other_waits_are_said_as_they_are(self):
        other = dict(waits("medlar"), text="medlar is waiting for unlock at boot. It could not be unlocked from here (no Boot SSH)")
        got = health.restarts({}, [other], [], {}, NOW)
        self.assertEqual(got, [other])

    def test_with_other_news_in_the_same_message(self):
        got = health.restarts({}, [waits("quince"), {"kind": "wrong", "level": "warn", "text": "papaya: disk 91 %"}], [],
                              {"quince": AT}, NOW)
        title, text, level = health.message(got, "home")
        self.assertEqual((title, level), ("Kiwi home: quince waits for unlock", "bad"))
        self.assertEqual(text.splitlines(), ["quince waits for unlock. Restarted %s. Tap to unlock." % util.at(AT),
                                             "Wrong: papaya: disk 91 %"])


if __name__ == "__main__":
    unittest.main()
