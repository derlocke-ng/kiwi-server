"""The pictures Kiwi Apps shows of kiwi-server (kiwi.manifest, SCREENSHOTS): there, and within its limits: PNG, JPEG or
WebP, at most 4 MiB and 4096 px a side each (kiwi-updater's docs/app-authors.md)."""
import os
import struct
import sys
import time
import unittest
import unittest.mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path[:0] = [os.path.join(ROOT, "tests", "drills"), os.path.join(ROOT, "lib")]
import madeup                                                                                               # noqa: E402


class TestPictures(unittest.TestCase):
    def test_they_are_there_and_small_enough(self):
        with open(os.path.join(ROOT, "kiwi.manifest"), encoding="utf-8") as fh:
            names = dict(x.rstrip("\n").split("=", 1) for x in fh if "=" in x and x[0] != "#")["SCREENSHOTS"].split()
        self.assertEqual(len(names), 4)
        for name in names:
            path = os.path.join(ROOT, name)
            self.assertLessEqual(os.path.getsize(path), 4 << 20, name)
            with open(path, "rb") as fh:
                head = fh.read(24)
            self.assertEqual(head[:8], b"\x89PNG\r\n\x1a\n", name)
            self.assertLessEqual(max(struct.unpack(">II", head[16:24])), 4096, name)

    def test_the_network_they_show_is_well(self):
        """KIWI_PREVIEW_WELL: every machine and service answers, no problem, last night's backups."""
        with unittest.mock.patch.object(madeup, "WELL", "1"):
            listed, status = madeup.answers()
            looks = madeup.health(time.time())
        self.assertEqual({(w["ok"], w["state"], len(w["problems"])) for w in status["hosts"]}, {(True, "ok", 0)})
        self.assertLessEqual(max(w["facts"]["backup"]["age"] for w in status["hosts"] if w["facts"].get("backup")), 86400 / 2)
        self.assertTrue(all(s["ok"] for s in looks["services"]) and all(i["to"] for i in looks["incidents"]))
        self.assertEqual({x["name"] for x in listed["linked"]}, {"orchard"})


if __name__ == "__main__":
    unittest.main()
