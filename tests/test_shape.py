"""The shape of the control node's folder (shape.py): a mark the release that changes the folder raises, so that the own
update's guard never starts a release on a folder it cannot read (the review of 22 Dec 2026)."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from kiwiserver import shape  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TestShape(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.d, ignore_errors=True))

    def test_the_folder_carries_the_shape_of_the_release_that_wrote_it(self):
        self.assertEqual(shape.read(self.d), 0)                             # written before there was a mark
        self.assertEqual(shape.keep(self.d), (0, shape.SHAPE))
        self.assertEqual(shape.read(self.d), shape.SHAPE)
        ino = os.stat(os.path.join(self.d, shape.MARK)).st_ino
        self.assertEqual(shape.keep(self.d), (shape.SHAPE, shape.SHAPE))    # as it is: not written again
        self.assertEqual(os.stat(os.path.join(self.d, shape.MARK)).st_ino, ino)
        with open(os.path.join(self.d, shape.MARK), "w") as f:              # a newer release was here
            f.write("%d\n" % (shape.SHAPE + 1))
        self.assertEqual(shape.keep(self.d), (shape.SHAPE + 1, shape.SHAPE + 1))    # never lowered
        self.assertEqual(shape.read(self.d), shape.SHAPE + 1)
        with open(os.path.join(self.d, shape.MARK), "w") as f:
            f.write("not a number\n")
        self.assertEqual(shape.read(self.d), 0)

    def test_what_the_guard_did_is_said_once(self):
        self.assertEqual(shape.said(self.d), "")
        with open(os.path.join(self.d, shape.SAID), "w") as f:
            f.write("the new control image did not answer in five minutes:\n the one before runs again (x:2.1.0)\n")
        self.assertEqual(shape.said(self.d), "the new control image did not answer in five minutes: the one before runs again (x:2.1.0)")
        self.assertEqual(shape.said(self.d), "")

    def test_the_control_node_and_its_guard_use_it(self):
        with open(os.path.join(ROOT, "lib", "kiwiserver", "control.py")) as f:
            control = f.read()
        self.assertIn("shapemod.keep(self.dir)", control)
        self.assertIn("self._say_guard()", control)
        from kiwiserver import cli
        self.assertIn("from kiwiserver import shape; print(shape.SHAPE)", cli.OWN_NOTED)      # asked of the image before
        self.assertIn("control/%s" % shape.MARK, cli.OWN_GUARD)
        self.assertIn("control/%s" % shape.SAID, cli.OWN_GUARD)


if __name__ == "__main__":
    unittest.main()
