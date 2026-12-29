"""The control node's audit log shows a change (auditchain.py; GoBD Rz. 107–111): each entry names the hash of the one
before and is signed while the store is open."""
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import auditchain  # noqa: E402


class AuditChainTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = os.path.join(self.tmp, "audit.jsonl")
        os.makedirs(os.path.join(self.tmp, "secrets"))
        with open(os.path.join(self.tmp, "secrets", "seed"), "w") as fh:
            fh.write("S" * 32)
        self.key = auditchain.key_from_seed(self.tmp)

    def write(self, n, old=0, key=True):
        with open(self.log, "a") as fh:
            for i in range(old):                    # (lines from before the chain)
                fh.write(json.dumps({"time": "2026-12-01T10:00:0%d+0100" % i, "user": "admin", "what": "old %d" % i}) + "\n")
        for i in range(n):
            line = auditchain.entry({"time": "2026-12-12T10:00:%02d+0100" % i, "user": "admin", "what": "did %d" % i},
                                    auditchain.last_hash(self.log), self.key if key else None)
            with open(self.log, "a") as fh:
                fh.write(line + "\n")

    def lines(self):
        with open(self.log) as fh:
            return fh.read().splitlines()

    def put(self, lines):
        with open(self.log, "w") as fh:
            fh.write("\n".join(lines) + "\n")

    def test_an_untouched_log_shows_no_change(self):
        self.write(5, old=2)
        got = auditchain.verify(self.log, [self.key])
        self.assertEqual((got["lines"], got["chained"], got["signed"], got["broken"]), (7, 5, 5, []))
        self.assertEqual(got["since"], "2026-12-12T10:00:00+0100")
        self.assertIsNone(auditchain.key_from_seed(os.path.join(self.tmp, "nothing")))   # (store closed: no key)

    def test_last_line(self):
        for n in (0, 1, 65535, 65536, 65537, 131073):
            for tail in (b"", b"\n", b"\n \n\n"):
                with self.subTest(n=n, tail=tail):
                    line = b"x" * n
                    with open(self.log, "wb") as fh:
                        fh.write(line + tail)
                    self.assertEqual(auditchain.last_hash(self.log), auditchain.line_hash(line) if n else "")

    def test_unreadable_mark(self):
        self.put([json.dumps({"prev": "", "mac": "ñ"})])
        self.assertEqual(auditchain.verify(self.log, [self.key])["broken"], [(1, "changed after it was written")])

    def test_a_changed_line_shows(self):
        self.write(5)
        lines = self.lines()
        e = json.loads(lines[2])
        e["what"] = "nothing happened"
        lines[2] = json.dumps(e)
        self.put(lines)
        broken = auditchain.verify(self.log, [self.key])["broken"]
        self.assertIn((3, "changed after it was written"), broken)
        self.assertIn((4, "the line before it was changed or removed"), broken)

    def test_a_removed_line_shows_and_lines_dropped_from_the_front_do_not(self):
        self.write(5)
        lines = self.lines()
        self.put(lines[:2] + lines[3:])
        self.assertEqual(auditchain.verify(self.log, [self.key])["broken"], [(3, "the line before it was changed or removed")])
        self.put(lines[2:])                         # privacy.audit_days dropped the oldest
        self.assertEqual(auditchain.verify(self.log, [self.key])["broken"], [])

    def test_a_line_written_while_the_store_was_closed_is_chained_but_not_signed(self):
        self.write(2)
        self.write(1, key=False)
        got = auditchain.verify(self.log, [self.key])
        self.assertEqual((got["chained"], got["signed"], got["broken"]), (3, 2, []))

    def test_a_power_cut_is_no_change(self):
        """The lab, 29 Dec 2026: the control node's VM was cut off, its log ended in zero bytes, the next entry went into that line, and
        Compliance called the log changed for good."""
        for end in (b"\0" * 608, b'{"time": "2026-12-12T10:0', b"\0" * 70000):
            for key in (self.key, None):
                with self.subTest(end=end[:9], signed=bool(key)):
                    self.put([])
                    os.truncate(self.log, 0)
                    self.write(3)
                    with open(self.log, "ab") as fh:
                        fh.write(end)
                    got = auditchain.verify(self.log, [self.key])
                    self.assertEqual((got["torn"], got["broken"]), ([4], []))
                    for what in ("after it", "and on"):
                        auditchain.append(self.log, {"user": "admin", "what": what}, key)
                    got = auditchain.verify(self.log, [self.key])
                    self.assertEqual((got["torn"], got["broken"], got["chained"]), ([4], [], 5))
                    with open(self.log, "rb") as fh:
                        rows = fh.read().split(b"\n")
                    self.assertEqual((rows[3], json.loads(rows[4])["torn"], "torn" in json.loads(rows[5])), (end, len(end), False))
                    # somebody else's line in its place, or one of its bytes gone, shows as before
                    for other in (b"x" * len(end), end[1:]):
                        with open(self.log, "wb") as fh:
                            fh.write(b"\n".join(rows[:3] + [other] + rows[4:]))
                        self.assertIn((4, "not an entry"), auditchain.verify(self.log, [self.key])["broken"])

    def test_a_line_that_is_no_entry_is_no_power_cut(self):
        self.write(2)
        with open(self.log, "a") as fh:
            fh.write("something\n")
        self.assertEqual(auditchain.verify(self.log, [self.key])["broken"], [(3, "not an entry")])
        auditchain.append(self.log, {"user": "admin", "what": "after it"}, self.key)
        got = auditchain.verify(self.log, [self.key])
        self.assertEqual((got["broken"], got["torn"]), ([(3, "not an entry")], []))


if __name__ == "__main__":
    unittest.main()
