"""A desktop fetches a changed agent by its version number only: a change without a new number reaches nobody (found 22 Dec
2026, a day a fix of the disk binding was released that no desktop would have got)."""
import hashlib
import unittest

from kiwiserver import clientagent

# (the number, the first 16 digits of the agent's checksum): changed the agent? Raise clientagent.VERSION, then put both here
NOW = (46, "2fe0d08932ac6657")


class TestVersion(unittest.TestCase):
    def test_a_changed_agent_has_a_new_number(self):
        have = hashlib.sha256((clientagent.FACTS + clientagent.SCRIPT + clientagent.CIL).encode()).hexdigest()[:16]
        self.assertEqual((clientagent.VERSION, have), NOW, "the desktops' agent changed: raise clientagent.VERSION (desktops fetch "
                         "it by that number only) and put (VERSION, checksum) into NOW")


if __name__ == "__main__":
    unittest.main()
